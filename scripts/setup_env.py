"""Create .env with random local secrets. Run it again after an update: it adds new settings and never changes your own."""

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RANDOM = {"POSTGRES_PASSWORD", "LAB_READ_TOKEN", "LAB_EXECUTE_TOKEN", "LAB_SCENARIO_TOKEN", "AEGIS_SECRET_KEY", "AEGIS_DEMO_PASSWORD"}


def fill(line: str) -> str:
    name = line.partition("=")[0]
    return f"{name}={secrets.token_urlsafe(12 if 'DEMO' in name else 32)}" if name in RANDOM else line


def missing(example: str, mine: str) -> list[str]:
    """Settings the example has and this .env does not, each with the comment above it."""
    have = {line.partition("=")[0].strip() for line in mine.splitlines() if "=" in line and not line.lstrip().startswith("#")}
    out: list[str] = []
    notes: list[str] = []
    for line in example.splitlines():
        if line.startswith("#"):
            notes.append(line)
        elif "=" in line and line.partition("=")[0] not in have:
            out += [*notes, fill(line)]
            notes = []
        else:
            notes = []
    return out


def main(root: Path = ROOT) -> str:
    target, example = root / ".env", (root / ".env.example").read_text(encoding="utf-8")
    if not target.exists():
        target.touch(mode=0o600)
        target.write_text("\n".join(fill(line) for line in example.splitlines()) + "\n", encoding="utf-8")
        return "Created .env. The demo password is AEGIS_DEMO_PASSWORD in that file."
    mine = target.read_text(encoding="utf-8")
    new = missing(example, mine)
    if not new:
        return ".env is up to date, so nothing was changed."
    with target.open("a", encoding="utf-8") as f:
        f.write(("" if mine.endswith("\n") else "\n") + "\n# Added by setup_env.py after an update\n" + "\n".join(new) + "\n")
    names = [x.partition("=")[0] for x in new if not x.startswith("#")]
    return f"Added {len(names)} new setting{'' if len(names) == 1 else 's'} to .env: {', '.join(names)}. Your own settings were not changed."


if __name__ == "__main__":
    sys.stdout.write(main() + "\n")
