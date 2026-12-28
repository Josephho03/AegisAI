"""Connect a free AI model that runs on your own computer. Nothing is sent to the internet except the model download.

    python scripts/connect_ai.py            asks Ollama for the model, tests it, then turns it on in .env
    python scripts/connect_ai.py --off      goes back to the offline templates

Needs Ollama (https://ollama.com/download), open and running.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ENV = Path(__file__).resolve().parents[1] / ".env"
MODEL = "qwen3:4b-instruct"
QUESTION = "Thirteen failed sign-ins were followed by a success from an unknown device. In one sentence, what may have happened?"
SCHEMA = {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"]}


def put(values: dict[str, str]) -> None:
    """Change only these lines in .env and leave everything else as it is."""
    text = ENV.read_text(encoding="utf-8")
    for name, value in values.items():
        line = f"{name}={value}"
        text, found = re.subn(rf"^{name}=.*$", lambda _, line=line: line, text, flags=re.M)
        if not found:
            text = text.rstrip("\n") + f"\n{line}\n"
    ENV.write_text(text, encoding="utf-8", newline="\n")


def ask(url: str, path: str, body: dict[str, Any] | None = None, timeout: float = 900) -> Iterator[dict[str, Any]]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url + path, data, {"Content-Type": "application/json"})  # noqa: S310 - http(s) only, checked in main
    with urllib.request.urlopen(request, timeout=timeout) as reply:  # noqa: S310
        for line in reply:
            if line.strip():
                yield json.loads(line)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default=MODEL, help=f"another Ollama model (default {MODEL})")
    ap.add_argument("--url", default="http://127.0.0.1:11434", help=argparse.SUPPRESS)
    ap.add_argument("--off", action="store_true", help="go back to the offline templates")
    args = ap.parse_args()
    if not ENV.exists():
        sys.exit("There is no .env file yet. Run this first: python scripts/setup_env.py")
    if args.off:
        put({"AEGIS_AI_PROVIDER": "offline"})
        sys.exit("The AI model is off. Now run: docker compose up -d")
    if not args.url.startswith(("http://", "https://")):
        sys.exit("The address must start with http:// or https://.")

    try:
        names = [m["name"] for m in next(ask(args.url, "/api/tags", timeout=5))["models"]]
    except (OSError, ValueError, StopIteration):
        sys.exit("Ollama is not running. Install it from https://ollama.com/download, open it, then run this again.")
    if not {args.model, f"{args.model}:latest"} & set(names):
        print(f"Downloading {args.model}. This happens once and can take a while. The default model needs about 4 GB of free memory.")
        shown = -1
        try:
            for step in ask(args.url, "/api/pull", {"model": args.model}):
                if step.get("error"):
                    sys.exit(f"Ollama could not download it: {step['error']}")
                if step.get("total") and (percent := int(100 * step.get("completed", 0) / step["total"])) != shown:
                    shown = percent
                    print(f"\r  {percent}% of {step['total'] / 1e9:.1f} GB  ", end="", flush=True)
        except urllib.error.HTTPError as err:
            sys.exit(f"Ollama could not download it (HTTP {err.code}). Check the model name.")
        print()

    print("Asking it a test question. The first answer is the slowest.")
    started = time.monotonic()
    try:
        reply = next(ask(args.url, "/api/chat", {
            "model": args.model, "stream": False, "format": SCHEMA, "keep_alive": "30m", "options": {"temperature": 0, "num_predict": 200},
            "messages": [{"role": "user", "content": QUESTION}]}))
        answer = json.loads(reply["message"]["content"])["answer"]
    except (OSError, ValueError, KeyError, StopIteration) as err:
        sys.exit(f"The model did not answer properly ({type(err).__name__}). Nothing was changed.")
    speed = reply["eval_count"] / max(reply["eval_duration"] / 1e9, 0.001)
    print(f"  It said: {answer}\n  That took {time.monotonic() - started:.0f} s. It writes {speed:.0f} words or word parts a second.")
    # Measured with the default model at 8 word parts a second: 117 to 202 seconds for each of four incidents.
    print(f"  Expect an investigation to take roughly {max(5, round(1250 / speed / 5) * 5)} seconds on this computer.")
    if speed < 4:
        print("  That is slow. Close other programs, or try a smaller model: python scripts/connect_ai.py --model llama3.2:1b")
    put({"AEGIS_AI_PROVIDER": "ollama", "AEGIS_AI_MODEL": args.model})
    print("\nThe model is turned on in .env. Now run: docker compose up -d\nThen open Settings in AegisAI. The AI model should say Reachable.")


if __name__ == "__main__":
    main()
