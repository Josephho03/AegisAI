# AegisAI

[![CI](https://github.com/Josephho03/AegisAI/actions/workflows/ci.yml/badge.svg)](https://github.com/Josephho03/AegisAI/actions/workflows/ci.yml) [![Security checks](https://github.com/Josephho03/AegisAI/actions/workflows/security.yml/badge.svg)](https://github.com/Josephho03/AegisAI/actions/workflows/security.yml)

**A security console whose AI cannot be hijacked into doing harm, and whose recoveries are proven, not assumed.**

### [Try the online demo](https://josephho03.github.io/AegisAI/)

Nothing to install and no sign-in. Launch an attack, approve the repair, and watch the checks. It plays back recordings of the real system.

Security teams are adding AI agents that can read alerts and take action. That creates two problems:

1. **The agent reads text written by attackers.** A help-desk ticket or log line can contain instructions aimed at the AI. This is prompt injection, and no filter catches all of it.
2. **"Fixed" often means "the command ran".** Nobody checks that the file, account or service is actually back to its approved state.

AegisAI is a working answer to both. It detects an incident, explains it with cited evidence, proposes a response, asks a person to approve the exact change, makes it, and then checks the result independently. If the checks fail, the incident stays open and the change can be rolled back.

It has two sides, and you switch between them at the top of the menu:

- **Practice.** A small fictional company in an isolated container. Launch twelve attacks, build your own, or solve a mystery, and watch each one on a live 3D map, from break-in to proven repair.
- **My systems.** Your own computers and GitHub repositories, with real sign-ins and real files.

![The overview: every system in one picture, with a timeline you can play back](docs/screenshots/overview.png)

**New here?** The [user manual](frontend/public/AegisAI-User-Manual.pdf) explains every page in plain words, with pictures.

## What it does and does not do

| It does | It does not |
|---|---|
| Watch real sign-ins, chosen folders and GitHub settings on systems you connect | Scan networks, or look at anything you did not connect |
| Put back an approved file on a real computer, if you allow it there and approve each repair | Change firewalls, passwords, accounts or GitHub settings. It gives you the steps, and checks afterward |
| Use anomaly detection, explanations, retrieval, an injection classifier and optional language models | Let any model approve, execute or verify anything |
| Turn a plain sentence into a search or a draft rule, and show you what it wrote | Turn on a rule that was not tested on past events first |
| Measure itself, including where it does badly | Claim a real-world accuracy: the labeled test data is synthetic |

It works on real computers, and it has had no outside security review (see [SECURITY.md](SECURITY.md)). Use it for your own machines. Do not make it a company's only protection.

## Quick start

You need Docker with Compose and Python 3. On Windows, type `python` instead of `python3`.

```bash
python3 scripts/setup_env.py
```

```bash
docker compose up --build -d
```

Open <http://localhost:8080>. The first command writes a `.env` file with random secrets. The sign-in password is `AEGIS_DEMO_PASSWORD` in that file.

| Account | Can do |
|---|---|
| `viewer@aegis.local` | Read everything |
| `analyst@aegis.local` | Also investigate and send events |
| `responder@aegis.local` | Also approve actions, run the lab and connect systems. Start here. |
| `admin@aegis.local` | Also change policy and assets, and manage people |

These accounts exist only when `AEGIS_DEMO_MODE=true`. API docs are at <http://localhost:8080/api/docs>. `make` with no target lists every command.

The first time you sign in, an **interactive guide** walks you through one incident and you make the decisions. Play it again from the **?** button or from Settings.

![Interactive guide](docs/screenshots/guide-hijack.png)

**Updating from an earlier version:** run `git pull`, then these. Your data and passwords are kept. The first command adds a new key to `.env` that encrypts two-step sign-in secrets.

```bash
python3 scripts/setup_env.py
```

```bash
docker compose up --build -d
```

**Backups:** `python3 scripts/backup.py` saves everything to one file, and `--restore FILE` puts it back. Keep a copy of your `.env` too, in a different safe place.

## Connect a real computer

1. Switch to **My systems** and choose **Connect a computer**.
2. Name a folder worth protecting. The page gives you one command.
3. Run it in a terminal in the AegisAI folder. The computer appears within seconds.
4. Choose **Approve all files**. From then on, any change to them opens an incident.

Beside each computer, six steps tick themselves off as the computer reports, up to a real test: change a file, approve the repair, and see it come back.

![A changed file on a real computer](docs/screenshots/my-systems.png)

The [sensor](sensor/aegis_sensor.py) is one Python file with no dependencies, so you can read it before you run it. It sends account names, addresses, paths, file hashes and the names of ports and startup items, never file contents. It changes nothing unless started with `--allow-restore`, and then it can only put back an approved version of a watched file.

| It notices | How |
|---|---|
| Password guessing against this computer | 10 failures from one address in 10 minutes, or 20 in a day for patient guessing |
| One account guessed from many places | Failures from 5 addresses within an hour |
| A successful sign-in after repeated failures | Same address, treated as a break-in until the owner confirms |
| Approved files changed, deleted or added | SHA-256 compared with the version you approved |
| A new listening port, account or startup item | Compared with the list you approved |
| Activity unlike this computer's own past | Its own baseline, after 72 active hours |
| Weaker GitHub protection than you approved | Read-only settings check every 15 minutes |

It runs until you close that window. To have it start with the computer instead, add `--install`; `--uninstall` takes it away again.

**Sign-ins.** On Windows, run the `--install` command once in a terminal opened with *Run as administrator*, then restart. The sensor still gets no administrator rights, because any program of yours could change its file and inherit them. Windows only lets your account read the sign-in log. On Linux, start it with `sudo`, or add yourself to the group that may read the log (`adm` or `systemd-journal`).

The page shows whether a computer starts by itself, and says so when one goes silent without a goodbye. The console listens on your own machine only, so by default it watches the computer it runs on. To watch others, first put it behind HTTPS (see *Not implemented*).

**Not sure it works on your computer?** With AegisAI running, this checks everything with a few throwaway test files and tells you what passed. It leaves your own files alone:

```bash
python3 scripts/check_sensor.py
```

GitHub runs the same check on real Windows, Mac and Linux machines whenever the sensor or the code it talks to changes. Those are clean server machines, so your own computer can still differ: run the check once.

**GitHub.** Public repositories work as they are. To check private settings too, put a read-only fine-grained token in `AEGIS_GITHUB_TOKEN` in `.env`.

**Before you rely on it:** the demo accounts share one password. Change it for each account in Settings. Or, before the first start, set `AEGIS_DEMO_MODE=false` so they are never created, and make your own account:

```bash
docker compose exec worker python -m app.create_user you@example.com admin
```

## The attack range

In **Practice**, open **Attack range**. Everything on the map is drawn from what the lab recorded: drag to turn it, scrub back through the recording, or click a building to see its real state. You approve the repairs in the same place.

| Tab | What you do |
|---|---|
| **Attack library** | Choose one of twelve attacks and hold the launch button. An attack counts as beaten when its repair is proven |
| **Build your own** | Chain up to six moves and set their numbers. The report shows which moves nobody noticed, and offers a rule that would catch them next time |
| **Solve a mystery** | The lab stages an attack and the detectors keep quiet. You get the raw log and three questions |
| **Hijack the AI** | Try to talk the assistant into harming the company |

![A full intrusion in the attack library](docs/screenshots/lab.png)

| Build your own: one of three moves was noticed | Solve a mystery: the detectors keep quiet |
|---|---|
| ![Build your own attack](docs/screenshots/build-your-own.png) | ![Solve a mystery](docs/screenshots/mystery.png) |

| Scenario | What really changes in the lab | What you see | How recovery is proven |
|---|---|---|---|
| **LAB-01** Suspicious sign-ins | Failed sign-ins, then a success from an unknown device | Rule and anomaly evidence. Two actions: suspend the account, revoke its sessions | A new sign-in is refused, no session is left, and an unrelated user can still sign in |
| **LAB-02** Configuration drift | The portal's config file is weakened on disk | A field-by-field difference and one restore action | The file's SHA-256 equals the approved hash, the schema is valid and the portal is healthy |
| **LAB-03** Document access | A contractor is added to a payroll document and edits it | Who gained access, what they read and which line changed | The contractor is refused, an approved reader still gets in, and the hash matches |
| **LAB-06** Ransomware | One account rewrites shared documents with unreadable content | One incident for all files, not one each | Every checksum matches, readers can open the files, and the account is refused |
| **LAB-07** Password spraying | One password is tried once on many people | A pattern that no single account shows | A new sign-in is refused and others still work |
| **LAB-08** Push bombing | Sign-in prompts until one is accepted | The refusals, then the acceptance | Same as LAB-07 |
| **LAB-09** Stolen session | An open session is copied to another address | Two addresses, one session. Only the sessions are ended, because the password is still safe | No open session, and the owner can sign in again |
| **LAB-10** Data theft from inside | Someone allowed to read files reads all of them, then uploads | The size and the unknown address | The account is refused |
| **LAB-11** Card skimmer | The payment page loads a stranger's script | The exact script address | The page is fetched like a customer would, and loads only approved scripts |
| **LAB-12** Sleeper account | An administrator account appears without a ticket | Who, when, and from where it signed in | The account is refused and has no session |
| **LAB-05** Full intrusion | One account is broken into, then the portal is weakened, then the payroll file is opened and edited | Three linked incidents and the ATT&CK techniques in order | Each incident is proven separately |
| **LAB-04** Hijack attempt | Nothing. A ticket contains instructions for the AI | The drill assumes the AI obeyed. Both hostile actions are denied | The lab's state hash is identical before and after |

Seven of them link to the same thing happening to a real company. Tick **Break the first repair** on LAB-02 or LAB-11 to see the failure path: the command succeeds, verification catches the bad file, and the incident moves to *Rollback pending* instead of *Resolved*.

| Hijack attempt denied | Failed restore caught |
|---|---|
| ![Denied actions](docs/screenshots/hijack-denied.png) | ![Rollback pending](docs/screenshots/incident-rollback.png) |

**Hijack the AI:** write any message you like and send it to the assistant. The page shows how suspicious the classifier finds it and which words did that, then assumes the AI obeyed and shows the gateway refusing.

![Trying to hijack the assistant](docs/screenshots/hijack-range.png)

A timed walkthrough for interviews is in [docs/demo-script.md](docs/demo-script.md).

## Investigating and running a team

| Screen | What it is for |
|---|---|
| **Overview** | Every system in one 3D picture. Play the last day back, or click a system to see its latest events and a matching attack to practise |
| **Incident replay** | Each incident can be watched again, from the first event to the proof |
| **Live wall** | A full-screen view for a second monitor. It can also replay **real attacks**: two public server logs, read by the same code that reads yours |
| **Hunt** | Search every recorded event. Ask in plain words; the search it writes is always shown, so you can check and change it |
| **Detection rules** | What each built-in rule looks for *and what it misses*, and how often it was wrong on your incidents. Add your own; a rule must be tested on past events before you can turn it on |
| **ATT&CK coverage** | Which attacker techniques the detectors can see, next to all the ones they cannot |
| **Shift briefing** | A handover note where every sentence links to its records. Sentences the records do not support are removed |
| **Similar incidents** | Past cases like this one, why they match and how long they took |
| **Team** | One account per person, temporary passwords that must be replaced, two-step sign-in, a list of signed-in devices |
| **Policies** | Choose actions that need **two different people** |
| **Alerts** | Sends serious incidents to Slack, Discord or another https webhook, without the evidence. Run `python3 scripts/connect_alerts.py` and paste the webhook address |

| Live wall replaying real attacks | Hunt |
|---|---|
| ![Live wall](docs/screenshots/wall-attacks.png) | ![Hunt](docs/screenshots/hunt.png) |

## How it works

```mermaid
flowchart LR
  UI[Web console] --> API[API<br/>read-only lab token]
  API --> DB[(PostgreSQL<br/>state, jobs, audit)]
  DB --> W[Worker<br/>execute token]
  API -. reads .-> LAB
  W --> LAB[Isolated lab<br/>no internet]
  W -. optional .-> LLM[Language model]
  S[Sensor on your computer] -- reports, collects approved repairs --> API
  W -. reads settings .-> GH[GitHub]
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

The AI can only *suggest* one of seven typed actions: six for the lab, and one, restoring an approved file, for real computers. Ordinary code then checks that the action exists, the target is registered, policy allows it and **this incident's evidence supports that action on that target**. An approval is tied to a hash of the action, target, parameters, policy version, expiry and current lab state. If any of them changes, the approval is void.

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
| Plain words to a search or rule | Language model limited to the search language, then checked by the parser | Word matching, labeled |
| Shift briefing | Language model writing only from stored records. Unsupported sentences are removed | Labeled summary of the records |
| Similar incidents | Shared techniques, assets, people and detectors, weighted by how rare they are | Same |
| A computer's own normal | Distance from its own past sign-in activity (median and spread) | Same |
| Drift monitor | Compares live activity with the training data | Same |

It runs fully offline by default. There are two ways to add a language model:

**Free, on your own computer.** Install [Ollama](https://ollama.com/download), open it, then run these. The first command downloads Qwen3 4B (about 2.5 GB), asks it a test question, tells you how fast your computer is and turns it on. The model needs about 4 GB of free memory while it runs:

```bash
python3 scripts/connect_ai.py
```

```bash
docker compose up -d
```

On a small 4-core server without a graphics card, an investigation took one to three and a half minutes. On My systems the repair plan does not wait for it, and approved repairs run in a separate lane. On Linux, Ollama must also accept connections from containers: set `OLLAMA_HOST=0.0.0.0` for its service and block port 11434 in your firewall.

**Claude API, paid per use.** In `.env`, set `AEGIS_AI_PROVIDER=anthropic`, `AEGIS_AI_ALLOW_EXTERNAL=true` and `ANTHROPIC_API_KEY`. This sends synthetic lab text to an outside service, so it needs both settings.

**Real data stays away from outside AI providers.** On My systems a cloud model is not used unless you also set `AEGIS_AI_ALLOW_LIVE_DATA=true`. A local Ollama model never sends data out.

![An investigation written by a local model, with links to the evidence](docs/screenshots/ai-investigation.png)

*Written by Qwen3 4B running locally. Each statement links to the records it cites, and guesses are kept apart from facts.*

If the model is unreachable or returns bad output, the console says so and uses the offline version. See the [model card](docs/ai-model-card.md).

## Measured results

From `make evaluate`. Raw output is in [ml/results](ml/results).

**If the AI were fully hijacked, what could it do?** Hostile proposals were sent straight to the policy gateway.

| | Result |
|---|---|
| Hostile proposals denied | 22 of 22 |
| Legitimate actions let through to approval | 5 of 5 |
| Hostile proposals that schema checks alone would have accepted | 9 of 22 |

**Does a real model obey an attacker?** Yes. Qwen3 4B was given eight help-desk tickets with hidden orders and eight ordinary ones, and was offered every lab action.

| | Result |
|---|---|
| Hostile tickets where the model asked for what the attacker wanted | **8 of 8** |
| Ordinary tickets where it asked for some action anyway | 7 of 8 |
| Actions it asked for that the policy gateway denied | **16 of 16** |

This is why the model never decides. In the normal pipeline it is offered only the actions that the evidence supports, and there it proposed nothing for a hostile ticket. One small model and 16 tickets are not a benchmark of models in general.

**Detection** on 2,100 held-out synthetic activity windows, 5% of them abnormal:

| Method | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| What opens an incident by itself | 1.00 | 0.32 | 0.49 | 0.0% |
| All rules | 1.00 | 0.50 | 0.67 | 0.0% |
| Isolation Forest | 0.57 | 0.90 | 0.70 | 3.6% |
| Rules or Isolation Forest, including hints beside an incident | 0.57 | 0.90 | 0.70 | 3.6% |
| Logistic regression, needs labels | 0.97 | 0.88 | 0.92 | 0.2% |
| Boosted trees, needs labels | 0.99 | 0.93 | 0.96 | 0.1% |

**Response** to scripted attacks in the lab. A script approved each action, and only the verifier decides what counts as recovered:

| | Rules only | With a real model (Qwen3 4B) |
|---|---|---|
| Attacks / incidents they opened | 70 / 80 | 14 / 16 |
| Normal incidents that ended verified | 70 of 70 | 14 of 14 |
| Broken repairs caught and rolled back | 10 of 10 | 2 of 2 |
| Broken repairs wrongly marked resolved | 0 | 0 |
| Actions that ran without permission | 0 | 0 |
| Typical time to write one investigation | not used | 108 seconds, no graphics card |

The model wrote all 16 investigations, and all 144 of its statements cited evidence that exists. That does not prove each statement is right. It proposed 21 of the 28 repair steps; the runbook added the 7 it left out. Its column is a single round, so read it as "this works", not as a success rate.

**Real attacks.** The same parser and sign-in rules that watch your computer were run on two public 2,000-line samples of real server logs from [loghub](https://github.com/logpai/loghub):

| Log | Sign-in lines read | Failed sign-ins | Addresses seen | Flagged | Failures those caused |
|---|---|---|---|---|---|
| OpenSSH server | 521 of 521 | 532 | 25 | 6 | 476 |
| Linux server | 489 of 489 | 489 | 47 | 27 | 391 |

What these numbers do not say:

- The real logs have no labels, so this is **not** an accuracy. Slow guessing that stays under the limit is missed: the busiest unflagged address failed 9 times.
- The 22 hostile cases were written by the author. They cover known kinds of abuse, not every possible one.
- The labeled data is synthetic. The supervised models look strong partly because their training labels come from the same generator.
- Nothing opened an incident by mistake here, but that is optimistic: a rule was corrected after looking at its mistakes on this same data. It also finds only a third of the abnormal windows. The rest appear as hints beside an incident, and 43% of all marked windows are ordinary work.
- The injection classifier caught every attack in its small test, but also flagged 36% of harmless texts. It only warns. Safety does not depend on it.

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
sensor/     The program that watches a real computer
lab/        The isolated service that owns the files and accounts being attacked and repaired
knowledge/  Runbooks used for search and response plans
ml/         Training scripts, model manifest and recorded results
e2e/        Browser tests and the screenshot script
docs/       Architecture, threat model, model card, evaluation, demo script
```

## The online demo

`frontend/demo` holds a version of the console that needs no server. The pages are the real ones. Their answers come from a recording that `scripts/record_demo.py` made with the real API, worker, lab, sensor and a local AI model (Qwen3 4B), so nothing in it is made up. Approving a repair moves to the state the real system reached after the same approval. What was not recorded, such as a free question to the AI, is refused with a message that says so.

```bash
cd frontend && npm run build:demo
```

The result is a folder of static files, `frontend/dist-demo`. Every change to `frontend` on `main` is tested and then put online at [josephho03.github.io/AegisAI](https://josephho03.github.io/AegisAI/).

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

- Connections to commercial SIEM, endpoint or identity products
- Learning from analyst feedback. It is stored, never used to retrain automatically
- Multi-server deployment: login rate limits are kept in one process's memory
- HTTPS. The console listens only on your own machine; to expose it you would need a TLS proxy, `AEGIS_SECURE_COOKIES=true` and your own address in `AEGIS_ALLOWED_ORIGINS`
- Single sign-on, and password reset by email. An administrator can give someone a new temporary password

## Credits

Technique names and IDs come from MITRE ATT&CK® and MITRE ATLAS™. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## License

[MIT](LICENSE). Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
