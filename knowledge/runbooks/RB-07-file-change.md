---
id: RB-07
title: An approved file changed on a real computer
incident_type: host_file_change
version: 1
scope: live
---
## Recognize
A file you approved now has a different SHA-256, or is gone. One file is often an ordinary edit. Many files changing within minutes is how ransomware behaves.

## Investigate
Ask first whether you, a colleague or an update changed it. Open the file and look. If many files changed at once and you did not do it, disconnect the computer from the network before anything else.

## Repair
If the change was yours, choose Accept the change, and it becomes the new approved version. If not, approve the restore: the sensor puts back the approved copy with HOST_RESTORE_FILE. It works only if the sensor was started with --allow-restore.

## Verify
AegisAI reads the file from the disk again and compares its SHA-256 with the approved one, twice, a moment apart. If the file changes back, some program is still writing it, and the incident stays open.

## Roll back
The version that was there before the restore is saved on the same computer. If the checks fail, roll back to it from the incident.
