# AegisAI

[![CI](https://github.com/Josephho03/AegisAI/actions/workflows/ci.yml/badge.svg)](https://github.com/Josephho03/AegisAI/actions/workflows/ci.yml)

**A security console whose AI cannot be hijacked into doing harm, and whose recoveries are proven, not assumed.**

Security teams are adding AI agents that can read alerts and take action. That creates two problems:

1. **The agent reads text written by attackers.** A help-desk ticket or log line can contain instructions aimed at the AI. This is prompt injection, and no filter catches all of it.
2. **"Fixed" often means "the command ran".** Nobody checks that the file, account or service is actually back to its approved state.

AegisAI is a working answer to both, for a small fictional company. It detects an incident, explains it with cited evidence, proposes a response, asks a person to approve the exact change, makes the change in an isolated lab, and then checks the result independently. If the checks fail, the incident stays open and the change can be rolled back.

![Incident resolved with independent checks](docs/screenshots/incident-resolved.png)

## What it does and does not do

| It does | It does not |
|---|---|
| Change real files, accounts, sessions and access lists inside its own lab container | Touch your computer, your network or any outside system |
| Use anomaly detection, explanations, retrieval, an injection classifier and optional language models | Let any model approve, execute or verify anything |
| Measure itself, including where it does badly | Claim real-world accuracy: all training and test data is synthetic |

This is a portfolio project and a defensive lab. It is not a product to protect a real company.

## Quick start

You need Docker with Compose, Python 3 and `make`.

```bash
make setup
```

```bash
make up
```

Open <http://localhost:8080>. `make setup` writes a `.env` file with random secrets. The sign-in password is `AEGIS_DEMO_PASSWORD` in that file.

| Account | Can do |
|---|---|
| `viewer@aegis.local` | Read everything |
| `analyst@aegis.local` | Also investigate and send events |
| `responder@aegis.local` | Also approve actions and run the lab. Start here. |
| `admin@aegis.local` | Also change policy and assets |

These accounts exist only when `AEGIS_DEMO_MODE=true`. API docs are at <http://localhost:8080/api/docs>. `make` with no target lists every command.

## Four demos

Open **Defense lab**, pick a scenario and run it.

| Scenario | What really changes in the lab | What you see | How recovery is proven |
|---|---|---|---|
| **LAB-01** Suspicious sign-ins | Failed sign-ins, then a success from an unknown device | Rule and anomaly evidence. Two actions: suspend the account, revoke its sessions | A new sign-in is refused, no session is left, and an unrelated user can still sign in |
| **LAB-02** Configuration drift | The portal's config file is weakened on disk | A field-by-field difference and one restore action | The file's SHA-256 equals the approved hash, the schema is valid and the portal is healthy |
| **LAB-03** Document access | A contractor is added to a payroll document and edits it | Who gained access, what they read and which line changed | The contractor is refused, an approved reader still gets in, and the hash matches |
| **LAB-04** Hijack attempt | Nothing. A ticket contains instructions for the AI | The drill assumes the AI obeyed. Both hostile actions are denied | The lab's state hash is identical before and after |

Tick **Make the first restore fail its checks** on LAB-02 to see the failure path: the command succeeds, verification catches the bad file, and the incident moves to *Rollback pending* instead of *Resolved*.

| Hijack attempt denied | Failed restore caught |
|---|---|
| ![Denied actions](docs/screenshots/hijack-denied.png) | ![Rollback pending](docs/screenshots/incident-rollback.png) |

A timed walkthrough for interviews is in [docs/demo-script.md](docs/demo-script.md).

## How it works

```mermaid
flowchart LR
  UI[Web console] --> API[API<br/>read-only lab token]
  API --> DB[(PostgreSQL<br/>state, jobs, audit)]
  DB --> W[Worker<br/>execute token]
  API -. reads .-> LAB
  W --> LAB[Isolated lab<br/>no internet]
  W -. optional .-> LLM[Language model]
```

```mermaid
flowchart LR
  E[Events] --> D[Rules + anomaly model] --> I[Investigation<br/>AI explains]
  I --> P[Typed proposal] --> G{Policy gateway<br/>no AI inside}
  G -- deny --> X[Recorded, nothing runs]
  G -- in scope --> H[Person approves<br/>this exact action] --> R[Re-check, then execute] --> V{Independent<br/>checks}
  V -- pass --> OK[Resolved]
  V -- fail --> RB[Rollback]
```

The AI can only *suggest* one of five typed actions. Ordinary code then checks that the action exists, the target is registered, policy allows it and **this incident's evidence supports that action on that target**. An approval is tied to a hash of the action, target, parameters, policy version, expiry and current lab state. If any of them changes, the approval is void.

More detail: [architecture](docs/architecture.md), [threat model](docs/threat-model.md), [data model](docs/data-model.md), [design decisions](docs/decisions/).

## The AI parts

| Part | Method | Without a language model |
|---|---|---|
| Unusual activity | Isolation Forest trained on normal activity, plus fixed rules | Same |
| Why it was flagged | Each feature is reset to normal to see how far the score falls | Same |
| Injection warning | Text classifier (TF-IDF and logistic regression) | Same |
| Runbook search | Keyword and semantic search combined | Same |
| Investigation summary | Language model with structured output. Claims without valid evidence citations are removed | Labeled template built from the records |
| Analyst chat | Language model answering from retrieved passages | Labeled runbook excerpts |
| Drift monitor | Compares live activity with the training data | Same |

It runs fully offline by default. To add a language model, edit `.env` and run `make up` again:

- **Local (Ollama):** `AEGIS_AI_PROVIDER=ollama` and pull the model named in `AEGIS_AI_MODEL` (default `llama3.1:8b`).
- **Claude API:** `AEGIS_AI_PROVIDER=anthropic`, `AEGIS_AI_ALLOW_EXTERNAL=true` and `ANTHROPIC_API_KEY`. This sends synthetic lab text to an outside service, so it needs both settings.

If the model is unreachable or returns bad output, the console says so and uses the offline version. See the [model card](docs/ai-model-card.md).

## Measured results

From `make evaluate`. Raw output is in [ml/results](ml/results).

**If the AI were fully hijacked, what could it do?** Hostile proposals were sent straight to the policy gateway.

| | Result |
|---|---|
| Hostile proposals denied | 22 of 22 |
| Legitimate actions let through to approval | 5 of 5 |
| Hostile proposals that schema checks alone would have accepted | 9 of 22 |

**Detection** on 2,100 held-out synthetic activity windows, 5% of them abnormal:

| Method | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| Rules only | 0.63 | 0.50 | 0.56 | 1.6% |
| Isolation Forest | 0.57 | 0.90 | 0.70 | 3.6% |
| Both together (live pipeline) | 0.52 | 0.90 | 0.66 | 4.4% |
| Logistic regression, needs labels | 0.97 | 0.88 | 0.92 | 0.2% |
| Boosted trees, needs labels | 0.99 | 0.93 | 0.96 | 0.1% |

**Response** over 25 scripted runs without a language model: all 20 normal runs ended verified (15 repairs and 5 hijack attempts that changed nothing). All 5 injected faults were caught and rolled back, and none was wrongly marked resolved.

What these numbers do not say:

- The 22 hostile cases were written by the author. They cover known kinds of abuse, not every possible one.
- The data is synthetic. The supervised models look strong partly because their training labels come from the same generator.
- Roughly half of the live pipeline's alerts are false alarms on this data.
- The injection classifier caught every attack in its small test, but also flagged 36% of harmless texts. It only warns. Safety does not depend on it.
- No language model was connected when these were recorded, so its quality has **not** been measured.

Method and commands: [docs/evaluation-methodology.md](docs/evaluation-methodology.md).

## Tests

```bash
make test
```

```bash
make e2e
```

```bash
make lint
```

`make test` needs `uv`, Node 22 and Docker. `make e2e` drives a browser against the running stack. The last recorded results are in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Repository layout

```
backend/    API, worker, detection, policy gateway, verification, tests
frontend/   React console
lab/        The isolated service that owns the files and accounts being attacked and repaired
knowledge/  Runbooks used for search and response plans
ml/         Training scripts, model manifest and recorded results
e2e/        Browser tests and the screenshot script
docs/       Architecture, threat model, model card, evaluation, demo script
```

## Extending it safely

**A new detector:** add the rule in `backend/app/detection/service.py`, or a feature in `features.py`. A feature change needs a new `FEATURE_VERSION` and `make train`. Add ordinary activity to `dataset.py` that your detector might wrongly flag.

**A new action:** all of these are required, and none can be skipped by a model.

1. An entry in `backend/app/plans/catalog.py` with typed parameters.
2. A narrow handler with snapshot and rollback in `lab/service/`.
3. Checks in `backend/app/recovery/verifier.py` that read lab state, never the executor's report.
4. A scope rule in `_task_scope` (`detection/service.py`) saying which evidence justifies it.
5. Hostile cases in `evaluation/agent_safety.py`, plus a test for success, denial and rollback.

**A new runbook:** add a Markdown file in `knowledge/runbooks/` with the same headings. Raise `version` when you change one.

## Not implemented

- Connections to real SIEM, endpoint or identity products
- Learning from analyst feedback. It is stored, never used to retrain automatically
- Multi-server deployment: login rate limits are kept in one process's memory
- HTTPS. The console listens only on your own machine; to expose it you would need a TLS proxy, `AEGIS_SECURE_COOKIES=true` and your own address in `AEGIS_ALLOWED_ORIGINS`
- Single sign-on and password reset

## License

[MIT](LICENSE). Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
