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
| Isolated lab with twelve attacks, one of them a full intrusion | `lab/service`, `incidents/scenarios.py` |
| Build your own attack, with a report of what was missed, and mysteries with a score | `incidents/drills.py`, `frontend/src/range/Build.tsx`, `Mystery.tsx` |
| 3D overview with a timeline, replay of every incident, and a picture of your own computers | `range/Command.tsx`, `Replay.tsx`, `Fleet.tsx`, `GET /scene` |
| Attack range: a 3D scene and recording made from logged events, and "Hijack the AI" | `frontend/src/range`, `backend/app/ai/redteam.py` |
| Live wall, and a replay of recorded real attacks | `pages/Wall.tsx`, `evaluation/real_logs.py` |
| Hunt, detection rules with a mandatory test, watchlist | `backend/app/hunting`, `api/hunt.py` |
| MITRE ATT&CK coverage map | `detection/attack.py`, `pages/Coverage.tsx` |
| Team accounts, two-step sign-in, two-person approval, outgoing alerts | `api/team.py`, `auth/`, `plans/service.py`, `alerts/` |
| Shift briefing, similar incidents, plain words to searches and rules | `ai/briefing.py`, `ai/assist.py` |
| Guided setup of a computer, a sensor that starts by itself, and a warning when one goes silent | `components/FirstSteps.tsx`, `sensor/`, `hosts/service.py` |
| Encrypted two-step keys, hourly check of the audit chain, backup and restore | `auth/sealed.py`, `jobs/worker.py`, `scripts/backup.py` |
| How often each rule was wrong, from the reason given when an incident is closed | `api/hunt.py`, `pages/Rules.tsx` |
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
| Backend and lab tests | 329 passed |
| Frontend tests, ESLint, TypeScript | 68 passed, clean. 20 of them play and check the recordings of the online demo, and one more compares its search with the server's answers |
| Online demo in a real browser, from its static files | All twelve attacks and a file on a real Linux computer played to the end with no open incident left. Both failed-repair drills stopped where they should. A ready-made plan and the mystery worked. Every page opened without errors, with no sideways scrolling at phone width |
| ruff, mypy | Clean |
| Browser tests against two separate Docker installs, on GitHub | 18 passed: 15 acceptance, 3 layout at 1440, 1024 and 390 pixels wide |
| **Sensor on real Windows, Mac and Linux machines, on GitHub** | All 7 checks passed on each: a changed and a deleted file caught, approved, put back and verified; real failed sign-ins, accounts, open ports and startup items read |
| **A real language model** (Qwen3 4B through Ollama, on this project's 4-core test machine) | Investigation, response proposal, chat, briefing, searches, draft rules and "Hijack the AI" all used it. Two injection runs gave the same result. Details in the [model card](docs/ai-model-card.md) |
| Security scans on GitHub | All four jobs passed. CodeQL found one real weakness in version 4, a text pattern that could stall the AI worker, which was fixed. The 5 others were read and are harmless: 4 take fixed error sentences for internal details, 1 is in a test |
| Browser tests on the production build, on this project's test machine | 23 passed: 18 acceptance, 3 layout, the manual, and a real changed file that was repaired after approval |
| Six benchmarks | All completed. The response benchmark ran 70 attacks with rules and 14 with a real model: every repair that could work was verified, and all 12 broken ones were rolled back |
| Update of a running version 3 with Docker Compose, with an incident waiting, two-step sign-in and an old sensor | Everything was kept. The incident got a fresh plan and was repaired and verified, the old key still signed in, and the old sensor kept reporting and put a real file back |
| Backup and restore with Docker Compose, here and on GitHub | Changed data came back, a table from a newer version was gone, and a damaged file changed nothing |
| Docker restarted under a running AegisAI, on GitHub | All five parts came back by themselves |
| **The sensor starting by itself, on real Windows, Mac and Linux machines, on GitHub** | It started in the background, noticed a changed file and could be removed again. On Windows, an ordinary user without administrator rights was told why sign-ins are hidden, and could read them after joining *Event Log Readers* |
| The sensor's self-check on one ordinary Windows 11 PC, with sensor 1.2.0 | Six of seven passed. The seventh, sign-ins, was not possible without administrator rights, and the check says so |

Checked on version 3 and not repeated:

| Check | Result |
|---|---|
| Fresh install with empty volumes | Pass |
| Real sensor on Linux: new program and open port against an approved list | Incident opened |
| Password guessing and a break-in, from log lines written for the test | Both caught |

Checked on version 2 and not repeated: a real GitHub check of this public repository without a token.

## Not checked
- **Windows sign-in records on an ordinary home computer.** On a Windows 11 PC, `scripts/check_sensor.py` passed for files, repairs, accounts, ports and startup items with sensor 1.2.0. Sign-ins need `--install` as administrator and a restart, which has not been done there yet. They were read on GitHub's Windows, Mac and Linux machines.
- **The Claude API with a real key.** That adapter was tested with a stand-in only. Ollama was tested with a real model.
- **Larger local models.** Only Qwen3 4B was measured in full.
- **GitHub with a token**, against real private settings. That path was tested with stand-in answers.
- **A computer's own baseline** has seen constructed activity only, so its false alarms on real machines are unknown.
- `make e2e` and `make test` as single commands: their parts were run directly.
- **Alerts to a real Slack, Discord or Teams channel.** That needs an account. Sending, and the message for a wrong address, were tested against a stand-in receiver.
- No outside security review or screen-reader test.

## Known limits
- Labeled data is synthetic. On it, no incident was opened by mistake, but only a third of the abnormal windows open one. The others are hints, and 43% of all marked windows are ordinary work.
- Password guessing below 20 failures a day from one address is missed, and so is a new address for every try.
- The check after a real repair is made by the same sensor program, reading the disk again.
- A 4-billion-parameter model obeyed hidden orders in every hostile ticket it was tested on. The gateway is what stops them, not the model.
- On a Mac, macOS keeps SSH sign-in records for a short time only, so a sensor that was off for long can miss some.
- The injection classifier flags 36% of harmless test texts.
- There is no single sign-on.
- Login rate limits are per process. Behind the bundled nginx, everyone shares one address limit.
- Frontend types are written by hand and can fall behind the API.
- Times in the benchmark measure software only, because approvals are scripted.

## Next
1. Measure a larger local model against the same tickets.
2. An outside security review.
3. Single sign-on, and a copy of the audit log kept outside the database.
