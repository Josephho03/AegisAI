---
id: RB-16
title: Large upload to an unapproved address
incident_type: data_theft
version: 1
---
## Recognize
An account reads many documents and then a large amount of data goes to an address that is not on the approved list. Every single read may be allowed, so only the whole story is suspicious.

## Investigate
Add up how much was sent and list the documents that were read just before. Check whether the person has a reason to send data there, for example a new supplier.

## Contain
Suspend the account with LAB_SUSPEND_TEST_ACCOUNT and end its sessions with LAB_REVOKE_TEST_SESSIONS. This stops more data from leaving. It cannot bring back what already left.

## Verify
Confirm that the account is refused, that it has zero active sessions, and that an unrelated account still signs in.

## Roll back
If the upload was agreed work, restore the account status from the snapshot and add the address to the approved list.

## Prevent
Close access on the day someone hands in their notice, limit who can read confidential files, and block uploads to addresses nobody approved. People whose data left may have to be told by law.
