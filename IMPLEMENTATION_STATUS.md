# Implementation status

Last checked: 27 December 2026.

## Built

| Feature | Where |
|---|---|
| Sign-in, four roles, workspace scope, CSRF, rate limits | `backend/app/auth`, `api/session.py` |
| Event intake with duplicate removal and redaction | `backend/app/telemetry` |
| Rules, Isolation Forest, explanations, drift monitor | `backend/app/detection` |
| Incident correlation, evidence-based task scope, state machine | `detection/service.py`, `incidents/state.py` |
| Investigation with citation checks; offline, Ollama and Claude providers | `backend/app/investigation`, `ai/providers.py` |
| Injection classifier, runbook search, analyst chat | `ai/injection.py`, `retrieval/`, `api/incidents.py` |
| Action catalog, policy gateway, bound approvals | `plans/`, `policies/gateway.py` |
| Execution, independent verification, rollback | `backend/app/recovery` |
| Reports, CSV export, append-only audit log | `reports/`, `audit/` |
| Isolated lab with four scenarios | `lab/service` |
| Five benchmarks | `backend/app/evaluation`, `ml/results` |
| Console: overview, incidents, assets, relationships, analyst, response, playbooks, policies, lab, evaluation, reports, audit, settings | `frontend/src/pages` |

## Checks run

| Command | Result |
|---|---|
| `make setup`, `make up` from a fresh clone with empty volumes | Pass. One extra setting was needed so image builds could download through the test machine's proxy |
| `make test-backend` | 81 passed |
| `make test-frontend` | 13 passed, build succeeded |
| `make lint` | Clean (ruff, mypy, ESLint, TypeScript) |
| Browser tests against the stack | 13 passed: 10 acceptance, 3 layout at 1440, 1024 and 390 pixels wide |
| `make evaluate` | All five completed. A second run on the fresh clone gave the same results, apart from timings |
| `make train`, `make reset`, `npm run screenshots` | Pass |
| Model set to Ollama with nothing listening | Pass: console reported it and used the labeled offline version |
| GitHub Actions: backend, frontend, browser tests on a clean machine, secret scan | [Passed](https://github.com/Josephho03/AegisAI/actions/runs/52113503094) |
| gitleaks 8.24.0 over all history | No leaks found |

## Not checked
- **No live language model.** The Claude and Ollama adapters were tested with stand-ins only. Try one before demonstrating it.
- **`make e2e`** as a whole: it installs a browser first, and the test machine already had one. The tests themselves ran.
- Mac and Windows. Only Linux was used.
- No outside security review or screen-reader test.

## Known limits
- Data is synthetic, and about half of the live pipeline's alerts on it are false.
- The injection classifier flags 36% of harmless test texts.
- Login rate limits are per process. Behind the bundled nginx, everyone shares one address limit.
- Frontend types are written by hand and can fall behind the API.
- Times in the benchmark measure software only, because approvals are scripted.

## Next
1. Connect a local Ollama model, run `make evaluate`, and publish whether it follows injected text.
2. Add a two-person rule for account suspension.
