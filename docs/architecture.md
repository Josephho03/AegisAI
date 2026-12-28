# Architecture

## Services

| Service | Job | Holds | Networks |
|---|---|---|---|
| `frontend` | nginx: serves the console, proxies `/api` | nothing | web |
| `api` | Sign-in, reads, approvals, queueing work | database, lab **read** token | web, data, lab |
| `worker` | Investigations in one lane, everything else in another, so a slow model never delays a repair | database, all lab tokens | web, data, lab |
| `lab` | Mock portal with real files, accounts, sessions and access lists | its own volume | lab |
| `postgres` | All state, the job queue and the audit log | | data |
| sensor | Runs on a real computer, outside Docker. Reports sign-ins and file hashes, and collects approved repairs | its own key, copies of approved files | reaches the console's address |
| `migrate` | Runs migrations and seeding once, then exits | | data, lab |

`data` and `lab` are internal Docker networks with no route out. The API and worker also join `web`, because GitHub and an optional language model must be reachable. Only the console is published, on `127.0.0.1`.

## Life of an incident

1. **Collect.** The worker triggers a scenario. The lab makes the change and emits events. The worker stores them once each, so repeats are harmless.
2. **Detect.** Integrity checks and rules run on events. Behavior is grouped into 10-minute windows per identity and scored by the Isolation Forest.
3. **Correlate.** Detections that share a subject or events join one incident. `_task_scope` works out which exact actions the evidence supports. **This happens before any model runs.**
4. **Investigate.** Redacted evidence and runbook passages go to the language model, or to a template. `grounding.py` removes claims that cite nothing real.
5. **Plan.** A model or runbook proposes typed actions. The gateway answers `deny`, `review` or `allow` and stores a rule-by-rule trace.
6. **Approve.** A responder sees the exact difference and approves a hash of it.
7. **Execute.** The worker locks the resource, reads live state again, repeats every check and calls the lab with the expected state hash and an idempotency key. The lab refuses if the state moved, and takes a snapshot first.
8. **Verify.** A separate module reads the lab again and makes real requests as test users.
9. **Finish.** All checks pass: resolved. Any check fails: rollback pending, and remaining actions stop.

## Real computers
The lab and My systems are two workspaces. Both use the same detection store, gateway, approval, execution and verification code. Only the last step differs: `hosts/channel.py` stands in for the lab client.

1. **Connect.** A one-time code, valid for 30 minutes, is exchanged for a key. The database keeps only its hash.
2. **Report.** The sensor calls out over HTTP. It opens no port, so nothing can connect to it.
3. **Approve a baseline.** A person approves files by hash. The sensor saves its own copy of each approved version.
4. **Repair.** The worker queues one of three task types: `inspect`, `restore`, `rollback`. The sensor collects it, checks the path, the approved hash and the expected current hash again, saves the current file, then writes.
5. **Verify.** The worker asks for a fresh hash from disk, twice with a pause, so a program that keeps changing the file is caught.
6. **Manual steps.** Password, firewall and GitHub changes are made by a person. *Check that it worked* then looks for new evidence before anything can be resolved.

## State machine

```mermaid
stateDiagram-v2
  [*] --> NEW
  NEW --> TRIAGED
  TRIAGED --> INVESTIGATING
  INVESTIGATING --> PLAN_READY
  PLAN_READY --> AWAITING_APPROVAL
  PLAN_READY --> VERIFYING: every action was denied
  AWAITING_APPROVAL --> EXECUTING
  EXECUTING --> VERIFYING
  VERIFYING --> RESOLVED: all checks pass
  VERIFYING --> AWAITING_APPROVAL: more actions left
  VERIFYING --> ROLLBACK_PENDING: a check failed
  ROLLBACK_PENDING --> ROLLED_BACK
  ROLLED_BACK --> REOPENED
  RESOLVED --> REOPENED
  REOPENED --> INVESTIGATING
```

Containment, failure and dismissal are left out of the picture. `incidents/state.py` has the full table, and one function enforces it. `RESOLVED` can only be reached from `VERIFYING`.

## Choices that differ from the original plan

| Plan | Built | Why |
|---|---|---|
| Tailwind and Motion | Plain CSS with variables | One small stylesheet is easier to read, and CSS transitions respect reduced motion |
| Generated TypeScript client | Hand-written types | Small API. The cost is that types can fall behind the backend |
| Hosted embeddings | Latent semantic analysis, trained locally | Works offline and is repeatable |
| Redis queue | PostgreSQL table with row locks | One less service, and a job commits together with the change that caused it |
| Three.js for the 3D range | A small canvas engine written for this project | One drawing file instead of a large library, and it stays still when a person asks for reduced motion |
| Rollback at any time | Rollback only after a failed check | Undoing a verified fix would restore the bad state |

Reasons in more depth: [decisions](decisions/).
