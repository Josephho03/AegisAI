# AegisAI: notes for coding agents

Defensive security console with two workspaces: `ws-lab` (isolated lab service) and `ws-live` (real computers through `sensor/`, GitHub read-only). FastAPI + worker + PostgreSQL + React. Read `docs/architecture.md` first.

## Rules that must not be broken
- The AI only proposes. Never let model output, retrieved text or event content reach approval, execution, verification or policy inputs.
- Every change goes through `plans/catalog.py` → `policies/gateway.py` → approval → `recovery/service.py` → `recovery/verifier.py`. No side doors.
- The API process never receives the lab execute or scenario token.
- Status changes only through `incidents/state.py:transition`. Only `VERIFYING` may lead to `RESOLVED`.
- The verifier reads state itself, from the lab or by asking the sensor to hash the file again. It never trusts the executor's result.
- No shell access, no Docker socket, no privileged containers, no host mounts, no scanning.
- On real computers the only change allowed is `HOST_RESTORE_FILE`: an approved version of a watched file, sensor started with `--allow-restore`, a person's approval every time. Auto-approve is lab-only.
- The sensor stays one readable standard-library file. It must never run a command it was sent or send file contents.
- Live data never reaches an external AI provider unless `AEGIS_AI_ALLOW_LIVE_DATA` is also set.
- Never present offline output as AI output. Never write a metric that no recorded run produced.
- No secrets in the repo. `.env` is generated and ignored.

## Commands
- `make setup && make up`: run it on http://localhost:8080
- `make test`, `make e2e`, `make lint`
- `make evaluate`: benchmarks into `ml/results`; then update the README tables
- One backend file: `cd backend && AEGIS_TEST_DATABASE_URL=... uv run pytest tests/test_authorization.py`

## Conventions
- Raise `DomainError(status, code, message)` for expected failures; messages are shown to users.
- Record security-relevant changes with `audit.service.record` in the same transaction.
- Schema changes need an Alembic migration.
- UI: colors and spacing come from CSS variables in `frontend/src/design`. No inline scripts (CSP).
- The 3D pictures (`frontend/src/range`) show only recorded events and states. Never animate something that no event says happened.
- A new lab attack needs: a stage in `lab/service/scenarios.py`, an entry in `incidents/scenarios.py`, a detector with its known gaps, a runbook, a verifier check, and tests for success, denial and rollback.
- Online demo (`frontend/demo`, `npm run build:demo`): the real pages played from a recording. Never edit `frontend/demo/recording` by hand; `scripts/record_demo.py` makes it. After an API change, run its `crawl` step again. What was not recorded must say so, never invent an answer.
- Changing `FEATURES` means a new `FEATURE_VERSION` and retraining.
