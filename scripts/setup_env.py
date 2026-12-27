"""Create .env with random local secrets. Never overwrites an existing file."""

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RANDOM = {"POSTGRES_PASSWORD", "LAB_READ_TOKEN", "LAB_EXECUTE_TOKEN", "LAB_SCENARIO_TOKEN", "AEGIS_DEMO_PASSWORD"}

target = ROOT / ".env"
if target.exists():
    sys.exit(".env already exists, so nothing was changed.")
lines = []
for line in (ROOT / ".env.example").read_text().splitlines():
    name = line.partition("=")[0]
    lines.append(f"{name}={secrets.token_urlsafe(12 if 'DEMO' in name else 32)}" if name in RANDOM else line)
target.touch(mode=0o600)
target.write_text("\n".join(lines) + "\n")
print("Created .env. The demo password is AEGIS_DEMO_PASSWORD in that file.")
