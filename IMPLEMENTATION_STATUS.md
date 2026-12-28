# Implementation status

Last checked: 28 December 2026.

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
| Isolated lab with five scenarios, one of them a full intrusion | `lab/service` |
| Attack range: a 3D scene and recording made from logged events, and "Hijack the AI" | `frontend/src/range`, `backend/app/ai/redteam.py` |
| Live wall, and a replay of recorded real attacks | `pages/Wall.tsx`, `evaluation/real_logs.py` |
| Hunt, detection rules with a mandatory test, watchlist | `backend/app/hunting`, `api/hunt.py` |
| MITRE ATT&CK coverage map | `detection/attack.py`, `pages/Coverage.tsx` |
| Team accounts, two-step sign-in, two-person approval, outgoing alerts | `api/team.py`, `auth/`, `plans/service.py`, `alerts/` |
| Shift briefing, similar incidents, plain words to searches and rules | `ai/briefing.py`, `ai/assist.py` |
| My systems: sensor, connect codes, file baselines, sign-in rules, approved restore, manual steps with a check | `sensor/`, `backend/app/hosts`, `detection/host.py` |
| GitHub settings watch, read-only | `backend/app/connectors/github.py` |
| One-command setup for a local AI model and for alerts, and a sensor self-check | `scripts/connect_ai.py`, `connect_alerts.py`, `check_sensor.py` |
| Security scans on every push and every week | `.github/workflows/security.yml`, `SECURITY.md` |
| Interactive guide at first sign-in, screen tour, replay from Settings | `frontend/src/components/Guide.tsx` |
| Six benchmarks, one on real attack logs | `backend/app/evaluation`, `ml/results` |
| Console: overview, my systems, incidents, assets, relationships, analyst, response, playbooks, policies, attack range, wall, hunt, rules, coverage, team, evaluation, reports, audit, settings | `frontend/src/pages` |

## Checks run on version 3

| Check | Result |
|---|---|
| Backend and lab tests | 193 passed (run in four parallel parts) |
| Frontend tests, ESLint, TypeScript | 26 passed, clean |
| ruff, mypy | Clean |
| Browser tests against two separate Docker installs | 18 passed: 15 acceptance, 3 layout at 1440, 1024 and 390 pixels wide |
| Fresh install with empty volumes | Pass |
| Upgrade of a running version 2 with an incident waiting for approval | Pass: incident kept, then approved, repaired and verified on version 3 |
| Six benchmarks | All completed; the response benchmark now covers LAB-05 |
| Real sensor on Linux: file changed, caught, approved, restored, verified | Pass |
| Real sensor on Linux: new program and open port against an approved list | Incident opened |
| Password guessing and a break-in, from log lines written for the test | Both caught |
| gitleaks 8.24.0 on the changes | No leaks found |

Checked on version 2 and not repeated: twelve failed sign-ins on a real SSH server, and a real GitHub check of this public repository without a token.

## Not checked
- **The sensor on Windows and Mac.** Windows records are tested from written samples only. Linux was the only real system.
- **No live language model.** The Claude and Ollama adapters were tested with stand-ins only.
- **GitHub with a token**, against real private settings. That path was tested with stand-in answers.
- **A computer's own baseline** has seen constructed activity only, so its false alarms on real machines are unknown.
- `make e2e` and `make test` as single commands: their parts were run directly.
- **Alerts to a real Slack, Discord or Teams channel.** Sending was tested against a stand-in receiver.
- No outside security review or screen-reader test.

## Known limits
- Labeled data is synthetic, and about half of the lab pipeline's alerts on it are false.
- The sensor runs only while its window is open.
- Guessing slower than 10 failures in 10 minutes from one address is missed.
- The check after a real repair is made by the same sensor program, reading the disk again.
- The injection classifier flags 36% of harmless test texts.
- Two-step sign-in keys are stored unencrypted in the database, and there is no single sign-on.
- Login rate limits are per process. Behind the bundled nginx, everyone shares one address limit.
- Frontend types are written by hand and can fall behind the API.
- Times in the benchmark measure software only, because approvals are scripted.

## Next
1. Run the sensor on Windows and Mac and record what happens.
2. Connect a local Ollama model, run `make evaluate`, and publish whether it follows injected text.
3. Start the sensor with the computer.
4. Single sign-on, and a copy of the audit log kept outside the database.
