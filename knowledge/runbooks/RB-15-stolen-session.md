---
id: RB-15
title: One session used from two places
incident_type: session_theft
version: 1
---
## Recognize
A session that was opened at one address is suddenly used from another one, and no new sign-in happened. The intruder copied the session, so the password and the second step were never asked for.

## Investigate
Compare the address that opened the session with the address that used it. A person who moves from office to home normally signs in again. List what was opened from the second address.

## Contain
End every session of the account with LAB_REVOKE_TEST_SESSIONS. Do not suspend the account: the owner did nothing wrong and the password is still secret.

## Verify
Confirm that the account has zero active sessions and that an unrelated account still signs in. The copied session is then worthless.

## Roll back
Sessions can be put back from the snapshot, but asking the owner to sign in again is safer.

## Prevent
Keep sessions short, tie them to one device, and look for malware on the computer the session was copied from. Changing the password alone does not end a session.
