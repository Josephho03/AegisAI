"""LLM adapters. A provider returns validated data or raises ProviderError; it never acts."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from ..config import get_settings

T = TypeVar("T", bound=BaseModel)
MAX_PROMPT_CHARS = 60_000


class ProviderError(Exception):
    pass


@dataclass
class Result[T]:
    value: T
    model: str
    latency_ms: float
    usage: dict[str, Any] = field(default_factory=dict)


class Provider(Protocol):
    name: str
    model: str

    def structured(self, system: str, prompt: str, schema: type[T]) -> Result[T]: ...
    def health(self) -> tuple[bool, str]: ...


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str, timeout: float):
        import anthropic

        self._sdk = anthropic
        self.model = model or "claude-opus-5-6"
        self._client = anthropic.Anthropic(timeout=timeout, max_retries=1)

    def structured(self, system: str, prompt: str, schema: type[T]) -> Result[T]:
        started = time.perf_counter()
        try:
            response = self._client.beta.messages.parse(
                model=self.model, max_tokens=16000, system=system,
                output_config={"effort": "medium"},
                messages=[{"role": "user", "content": prompt}], output_format=schema,
                # Security text can trip a safety classifier; let the API retry on a fallback model.
                betas=["server-side-fallback-2026-07-01"], fallbacks="default")
        except self._sdk.APITimeoutError as err:
            raise ProviderError("The model timed out") from err
        except self._sdk.APIStatusError as err:
            raise ProviderError(f"The model API returned HTTP {err.status_code}") from err
        except self._sdk.APIConnectionError as err:
            raise ProviderError("The model API is unreachable") from err
        except (ValidationError, ValueError) as err:
            raise ProviderError("The model returned malformed output") from err
        if response.stop_reason != "end_turn" or response.parsed_output is None:
            raise ProviderError(f"The model stopped early ({response.stop_reason})")
        return Result(response.parsed_output, response.model, (time.perf_counter() - started) * 1000,
                      {"input_tokens": response.usage.input_tokens, "output_tokens": response.usage.output_tokens})

    def health(self) -> tuple[bool, str]:
        try:
            self._client.models.retrieve(self.model)
            return True, "Reachable"
        except self._sdk.APIStatusError as err:
            return False, f"HTTP {err.status_code}"
        except self._sdk.AnthropicError as err:
            return False, type(err).__name__


class OllamaProvider:
    name = "ollama"

    def __init__(self, model: str, timeout: float, url: str, client: httpx.Client | None = None):
        self.model = model or "llama3.1:8b"
        self._http = client or httpx.Client(base_url=url, timeout=timeout)

    def structured(self, system: str, prompt: str, schema: type[T]) -> Result[T]:
        started = time.perf_counter()
        messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
        for attempt in range(2):  # one bounded correction
            try:
                response = self._http.post("/api/chat", json={
                    "model": self.model, "messages": messages, "stream": False,
                    "format": schema.model_json_schema(), "options": {"temperature": 0, "num_predict": 4000}})
                response.raise_for_status()
                body = response.json()
                text = body["message"]["content"]
            except httpx.TimeoutException as err:
                raise ProviderError("The local model timed out") from err
            except (httpx.HTTPError, KeyError, ValueError) as err:
                raise ProviderError("The local model is unavailable") from err
            try:
                value = schema.model_validate_json(text)
                return Result(value, self.model, (time.perf_counter() - started) * 1000,
                              {"input_tokens": body.get("prompt_eval_count"), "output_tokens": body.get("eval_count")})
            except ValidationError as err:
                if attempt:
                    raise ProviderError("The local model returned malformed output twice") from err
                messages += [{"role": "assistant", "content": text},
                             {"role": "user", "content": f"That did not match the schema: {err.errors()[:3]}. Reply with corrected JSON only."}]
        raise ProviderError("unreachable")

    def health(self) -> tuple[bool, str]:
        try:
            names = [m["name"] for m in self._http.get("/api/tags", timeout=3).json()["models"]]
        except (httpx.HTTPError, KeyError, ValueError):
            return False, "Ollama is not reachable"
        return (True, "Reachable") if self.model in names else (False, f"Model {self.model} is not pulled")


override: Provider | None = None  # set by tests and by the authorization drill


def get_provider() -> Provider | None:
    """None means deterministic offline mode."""
    if override is not None:
        return override
    cfg = get_settings()
    if cfg.ai_provider == "ollama":
        return OllamaProvider(cfg.ai_model, cfg.ai_timeout_seconds, cfg.ollama_url)
    if cfg.ai_provider == "anthropic" and cfg.ai_allow_external:
        try:
            return AnthropicProvider(cfg.ai_model, cfg.ai_timeout_seconds)
        except Exception:  # no credentials configured: stay offline rather than fail
            return None
    return None


def provider_for(is_lab: bool) -> Provider | None:
    """Real log data may go to a model on this computer. An outside provider needs a second, separate opt-in."""
    provider = get_provider()
    if provider and not is_lab and provider.name == "anthropic" and not get_settings().ai_allow_live_data:
        return None
    return provider


def status() -> dict[str, Any]:
    cfg, provider = get_settings(), get_provider()
    if provider is None:
        detail = "Deterministic templates and rules. No language model is configured."
        if cfg.ai_provider == "anthropic" and not cfg.ai_allow_external:
            detail = "An external provider is set, but AEGIS_AI_ALLOW_EXTERNAL is not true."
        elif cfg.ai_provider == "anthropic":
            detail = "An external provider is set, but no credential was found."
        return {"mode": "offline", "provider": "offline", "model": "none", "available": False, "detail": detail}
    ok, detail = provider.health()
    return {"mode": "llm" if ok else "offline", "provider": provider.name, "model": provider.model,
            "available": ok, "detail": detail, "external": provider.name == "anthropic"}
