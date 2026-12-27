# Data model

PostgreSQL, created by Alembic migrations. Models are in `backend/app/models`.

```mermaid
erDiagram
  WORKSPACE ||--o{ ASSET : owns
  WORKSPACE ||--o{ MEMBERSHIP : has
  USER ||--o{ MEMBERSHIP : has
  ASSET ||--o{ EVENT : emits
  LAB_RUN ||--o{ INCIDENT : opens
  INCIDENT ||--o{ INCIDENT_EVIDENCE : cites
  INCIDENT ||--o{ INCIDENT_TRANSITION : logs
  INCIDENT ||--o{ FINDING : explained_by
  INCIDENT ||--o{ RESPONSE_PLAN : has
  RESPONSE_PLAN ||--o{ RESPONSE_ACTION : contains
  RESPONSE_ACTION ||--o{ APPROVAL : needs
  RESPONSE_ACTION ||--o{ EXECUTION : runs
  EXECUTION ||--o{ VERIFICATION_CHECK : proven_by
  EXECUTION ||--o| ROLLBACK_RECORD : undone_by
  SNAPSHOT ||--o{ ROLLBACK_RECORD : restores
```

| Group | Tables |
|---|---|
| Access | `workspaces`, `users` (with the optional two-step key and hashed recovery codes), `memberships`, `auth_sessions` (only a hash of the token) |
| Inventory | `assets`, `identities`, `baselines` (approved content and hash) |
| Real computers | `sensors` (hashed key), `host_files` (approved and observed hash), `sensor_tasks` |
| Signals | `events`, `detections`, `detection_rules`, `indicators` (the watchlist), `saved_hunts` |
| Investigation | `incidents`, `incident_transitions`, `incident_evidence`, `relationships`, `findings`, `feedback` |
| Response | `response_plans`, `response_actions`, `policy_decisions`, `approvals`, `executions`, `snapshots`, `verification_checks`, `rollback_records` |
| Operations | `runbooks`, `runbook_versions`, `policies`, `jobs`, `activity_events`, `lab_runs`, `model_records`, `evaluations`, `audit_events` |

## Rules the database helps enforce
- `executions.idempotency_key` is unique, so one approval cannot run twice.
- `rollback_records.execution_id` is unique.
- `audit_events` rejects updates and deletes. Each row stores the hash of the one before it.
- Policies are versioned. A change adds a row, and plans remember the version they were made under.
- Files and accounts themselves live in the lab or on your computers, not here. The database holds hashes and observations.
