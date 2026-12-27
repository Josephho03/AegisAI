---
id: RB-02
title: Configuration drift on the sample portal
incident_type: config_drift
version: 1
---
## Recognize
The live configuration file has a SHA-256 hash that differs from the approved baseline. An approved change creates a new baseline first, so a mismatch without a new baseline version is unplanned drift.

## Investigate
Read the field-by-field difference. Changes to require_mfa, audit_logging, allowed_origins or debug weaken security and raise severity. The integrity check shows what changed, not who changed it, so record the missing author as a gap.

## Contain
Restoring the approved file is both containment and repair here. Use LAB_RESTORE_APPROVED_CONFIG with the registered baseline identifier. Never edit the live file by hand and never accept the drifted file as the new baseline.

## Verify
Recompute the file hash and compare it with the approved hash, validate the file against the configuration schema, and call the portal health endpoint. All three checks must pass before the incident is resolved.

## Roll back
If any check fails after the restore, stop, keep the incident unresolved, and write back the snapshot taken before the change. Confirm the hash equals the snapshot hash, then plan again.
