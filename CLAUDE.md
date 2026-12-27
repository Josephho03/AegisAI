# AegisAI: notes for coding agents

Defensive security lab. FastAPI + worker + PostgreSQL + React, with an isolated lab service. Read `docs/architecture.md` first.

## Rules that must not be broken
- The AI only proposes. Never let model output, retrieved text or event content reach approval, execution, verification or policy inputs.
- Every change goes through `plans/catalog.py` → `policies/gateway.py` → approval → `recovery/service.py` → `recovery/verifier.py`. No side doors.
- The API process never receives the lab execute or scenario token.
- Status changes only through `incidents/state.py:transition`. Only `VERIFYING` may lead to `RESOLVED`.
- The verifier reads lab state itself. It never trusts the executor's result.
- No shell access, no Docker socket, no privileged containers, no host mounts, no outside targets.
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
- Changing `FEATURES` means a new `FEATURE_VERSION` and retraining.
