from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", extra="ignore")

    database_url: str = "postgresql+psycopg://aegis:aegis@127.0.0.1:5432/aegis"
    lab_url: str = "http://127.0.0.1:9000"
    # Capabilities are split: the API process is given only the read token.
    lab_read_token: str = ""
    lab_execute_token: str = ""
    lab_scenario_token: str = ""

    demo_mode: bool = False
    demo_password: str = ""
    secure_cookies: bool = False
    secret_key: str = ""  # encrypts two-step keys in the database
    allowed_origins: str = "http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173"
    session_hours: int = 8
    max_body_bytes: int = 256_000

    ai_provider: Literal["offline", "anthropic", "ollama"] = "offline"
    ai_model: str = ""
    ai_allow_external: bool = False
    ai_timeout_seconds: float = 0  # 0 means 60 seconds for Claude and 10 minutes for a model on this computer
    ollama_url: str = "http://127.0.0.1:11434"

    # Real sign-in and file data stays on this machine unless this is also true.
    ai_allow_live_data: bool = False

    github_token: str = ""  # read-only checks of your own repositories; never returned by the API
    github_minutes: int = 15

    # Sends new incidents to a chat channel you own. Set only here, never through the website.
    alert_webhook_url: str = ""
    alert_min_severity: Literal["low", "medium", "high", "critical"] = "high"
    alert_lab: bool = False
    public_url: str = "http://localhost:8080"

    sensor_dir: Path = REPO / "sensor"
    knowledge_dir: Path = REPO / "knowledge"
    artifacts_dir: Path = REPO / "ml" / "artifacts"
    results_dir: Path = REPO / "ml" / "results"

    plan_ttl_minutes: int = 30
    job_lease_seconds: int = 60


@lru_cache
def get_settings() -> Settings:
    return Settings()
