---
id: RB-13
title: One password tried on many accounts
incident_type: password_spray
version: 1
---
## Recognize
One address fails to sign in to many different accounts, once each, and then gets into one. Every account on its own looks like a typing mistake, so the pattern is only visible when the failures are grouped by address.

## Investigate
Group failed sign-ins by source address, not by account. Find the account that let the address in and list what it opened afterwards.

## Contain
Suspend the account that opened with LAB_SUSPEND_TEST_ACCOUNT and end its sessions with LAB_REVOKE_TEST_SESSIONS. The accounts that refused the password need no action.

## Verify
Confirm that the account can no longer sign in, that it has zero active sessions, and that an unrelated account still signs in.

## Roll back
After the owner chooses a new password, restore the account status from the snapshot.

## Prevent
Refuse common passwords, ask for a second step at sign-in, and count failures for each address as well as for each account.
