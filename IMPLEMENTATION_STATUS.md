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
| Online demo: the real pages, played from a recording of the real system | `frontend/demo`, `scripts/record_demo.py` |
| Six benchmarks, one on real attack logs | `backend/app/evaluation`, `ml/results` |
| Console: overview, my systems, incidents, assets, relationships, analyst, response, playbooks, policies, attack range, wall, hunt, rules, coverage, team, evaluation, reports, audit, settings | `frontend/src/pages` |

## Checks run

| Check | Result |
|---|---|
| Backend and lab tests | 223 passed |
| Frontend tests, ESLint, TypeScript | 41 passed, clean. 10 of them play the recordings of the online demo, and one compares its search with the server's answers |
| Online demo in a real browser, from its static files | All five attacks, the failed-repair drill and a file on a real Linux computer played to the end with no open incident left; 19 pages opened without errors, with no sideways scrolling at phone width |
| ruff, mypy | Clean |
| Browser tests against two separate Docker installs, on GitHub | 18 passed: 15 acceptance, 3 layout at 1440, 1024 and 390 pixels wide |
| **Sensor on real Windows, Mac and Linux machines, on GitHub** | All 7 checks passed on each: a changed and a deleted file caught, approved, put back and verified; real failed sign-ins, accounts, open ports and startup items read |
| **A real language model** (Qwen3 4B through Ollama, on this project's 4-core test machine) | Investigation, response proposal, chat, briefing, searches, draft rules and "Hijack the AI" all used it. Two injection runs gave the same result. Details in the [model card](docs/ai-model-card.md) |
| Security scans on GitHub | All four jobs passed. CodeQL lists 5 findings: 4 read fixed error sentences as internal details, 1 is in a test |
| Six benchmarks | All completed |

Checked on version 3 and not repeated:

| Check | Result |
|---|---|
| Fresh install with empty volumes | Pass |
| Upgrade of a running version 2 with an incident waiting for approval | Pass: incident kept, then approved, repaired and verified |
| Real sensor on Linux: new program and open port against an approved list | Incident opened |
| Password guessing and a break-in, from log lines written for the test | Both caught |

Checked on version 2 and not repeated: a real GitHub check of this public repository without a token.

## Not checked
- **The sensor on an ordinary home or office computer.** The Windows and Mac machines above are GitHub's clean server images. `scripts/check_sensor.py` runs the same check anywhere.
- **The Claude API with a real key.** That adapter was tested with a stand-in only. Ollama was tested with a real model.
- **Larger local models.** Only Qwen3 4B was measured in full.
- **GitHub with a token**, against real private settings. That path was tested with stand-in answers.
- **A computer's own baseline** has seen constructed activity only, so its false alarms on real machines are unknown.
- `make e2e` and `make test` as single commands: their parts were run directly.
- **Alerts to a real Slack, Discord or Teams channel.** That needs an account. Sending, and the message for a wrong address, were tested against a stand-in receiver.
- No outside security review or screen-reader test.

## Known limits
- Labeled data is synthetic, and about half of the lab pipeline's alerts on it are false.
- The sensor runs only while its window is open.
- Guessing slower than 10 failures in 10 minutes from one address is missed.
- The check after a real repair is made by the same sensor program, reading the disk again.
- A 4-billion-parameter model obeyed hidden orders in every hostile ticket it was tested on. The gateway is what stops them, not the model.
- On a Mac, macOS keeps SSH sign-in records for a short time only, so a sensor that was off for long can miss some.
- The injection classifier flags 36% of harmless test texts.
- Two-step sign-in keys are stored unencrypted in the database, and there is no single sign-on.
- Login rate limits are per process. Behind the bundled nginx, everyone shares one address limit.
- Frontend types are written by hand and can fall behind the API.
- Times in the benchmark measure software only, because approvals are scripted.

## Next
1. Start the sensor with the computer.
2. Measure a larger local model against the same tickets.
3. An outside security review.
4. Single sign-on, and a copy of the audit log kept outside the database.
