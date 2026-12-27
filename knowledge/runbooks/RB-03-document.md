---
id: RB-03
title: Unexpected use of a protected document
incident_type: file_tamper
version: 1
---
## Recognize
An account outside the approved access list opened or changed a protected document, or the document hash no longer matches its approved copy.

## Investigate
Find how the account gained access. An access-list grant without a change ticket is the usual cause. Separate reads from writes, because reads expose content and writes damage integrity.

## Contain
Remove only the unapproved account from the document access list with LAB_RESTRICT_SAMPLE_FILE_ACCESS. Do this before restoring the file, otherwise the account can alter it again.

## Repair
Replace the altered document with the approved copy using LAB_RESTORE_SAMPLE_FILE and the registered baseline identifier.

## Verify
Request the document as the removed account and expect a refusal. Request it as an approved account and expect success. Compare the document hash with the approved hash.

## Roll back
Restore the previous access list or the previous file from its snapshot if an approved account loses access.
