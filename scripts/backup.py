"""Save everything AegisAI remembers to one file, or put such a file back. Docker must be running.

    python scripts/backup.py                      saves to backups/aegis-<date>.dump
    python scripts/backup.py --restore FILE       replaces what is there now, after you type RESTORE

A backup holds real data about your systems. Keep it as safe as the computer itself. Keep a copy of your .env too, in a
different safe place: without the AEGIS_SECRET_KEY in there, two-step sign-in has to be set up again.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASE = "aegis"
MAGIC = b"PGDMP"  # how every file from pg_dump -Fc starts


def compose(*words: str, stdin: object = None, stdout: object = None) -> int:
    try:
        return subprocess.run(["docker", "compose", *words], cwd=ROOT, stdin=stdin, stdout=stdout, check=False).returncode  # type: ignore[call-overload]  # noqa: S603, S607
    except FileNotFoundError:
        sys.exit("Docker was not found. Start Docker Desktop first.")


def sql(text: str) -> bool:
    return compose("exec", "-T", "postgres", "psql", "-q", "-U", "aegis", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", text) == 0


def save(note: str = "") -> None:
    folder = ROOT / "backups"
    folder.mkdir(mode=0o700, exist_ok=True)
    name, n = f"aegis-{time.strftime('%Y-%m-%d-%H%M%S')}{note}", 1
    while (target := folder / f"{name}{f'-{n}' if n > 1 else ''}.dump").exists():  # never on top of another backup
        n += 1
    part = target.with_suffix(".part")
    part.touch(mode=0o600)
    with part.open("wb") as out:
        code = compose("exec", "-T", "postgres", "pg_dump", "-U", "aegis", "-d", DATABASE, "-Fc", stdout=out)
    if code != 0 or not part.read_bytes()[:5] == MAGIC:
        part.unlink(missing_ok=True)
        sys.exit("The backup failed, so no file was kept. Is AegisAI running? Try: docker compose ps")
    part.rename(target)
    print(f"Saved {target} ({target.stat().st_size / 1_000_000:.1f} MB).")


def restore(file: Path) -> None:
    if not file.is_file() or file.open("rb").read(5) != MAGIC:
        sys.exit(f"This is not a backup made by this script: {file}")
    print(f"This replaces everything in AegisAI with {file.name}. What was added since then is lost.")
    if input("Type RESTORE to continue: ").strip() != "RESTORE":
        sys.exit("Nothing was changed.")
    # The backup is first built next to the data in use. Only a complete one takes its place, so a damaged file cannot do harm.
    fresh, old = f"{DATABASE}_restored", f"{DATABASE}_replaced"
    ready = sql(f"DROP DATABASE IF EXISTS {fresh} WITH (FORCE)") and sql(f"CREATE DATABASE {fresh}")
    if ready:
        with file.open("rb") as source:
            ready = compose("exec", "-T", "postgres", "pg_restore", "-U", "aegis", "-d", fresh, "--single-transaction", "--no-owner", stdin=source) == 0
    if not ready:
        sql(f"DROP DATABASE IF EXISTS {fresh} WITH (FORCE)")
        sys.exit("The backup could not be read, so nothing was changed. Send the lines above to whoever helps you.")
    if compose("stop", "api", "worker", "frontend") != 0:
        sys.exit("AegisAI could not be stopped, so nothing was changed.")
    save("-before-restore")  # a way back, in case it was the wrong file
    swapped = (sql(f"DROP DATABASE IF EXISTS {old} WITH (FORCE)")
               and sql(f"BEGIN; ALTER DATABASE {DATABASE} RENAME TO {old}; ALTER DATABASE {fresh} RENAME TO {DATABASE}; COMMIT"))
    if swapped:
        sql(f"DROP DATABASE {old} WITH (FORCE)")
    compose("up", "-d")  # also brings an older backup up to date
    if not swapped:
        sys.exit("The data could not be replaced, so it is as it was before. Send the lines above to whoever helps you.")
    print("Restored. Open AegisAI again in a moment.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Back up or restore everything AegisAI remembers.")
    ap.add_argument("--restore", type=Path, metavar="FILE")
    args = ap.parse_args()
    if args.restore:
        restore(args.restore.expanduser().resolve())
    else:
        save()
