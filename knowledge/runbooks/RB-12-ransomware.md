---
id: RB-12
title: Documents become unreadable together
incident_type: ransomware
version: 1
---
## Recognize
One account rewrites several documents within minutes and their contents turn into random-looking characters. People edit files; they do not do this to many files at once. This is what ransomware looks like from the outside.

## Investigate
Find the account that wrote the files and where it signed in from. List every document that no longer matches its approved copy. Note which files survived, because they show what the account could never reach.

## Contain
Suspend the account with LAB_SUSPEND_TEST_ACCOUNT and end its sessions with LAB_REVOKE_TEST_SESSIONS before restoring anything. If the intruder is still signed in, restored files are scrambled again.

## Repair
Restore each document from its approved copy with LAB_RESTORE_SAMPLE_FILE and the registered baseline identifier. Never pay for a key when a good copy exists.

## Verify
Compare every document hash with its approved hash, open each document as an approved account, and confirm that the suspended account is refused.

## Roll back
Each restore keeps the replaced file in a snapshot, so a wrong restore can be undone for that one document.

## Prevent
Give each account access only to the files it needs. In this lab payroll survives for exactly that reason. Keep copies that the account cannot change.
