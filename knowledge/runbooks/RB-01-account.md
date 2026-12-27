---
id: RB-01
title: Suspicious sign-in on a lab account
incident_type: account_compromise
version: 1
---
## Recognize
Many failed sign-ins followed by a success inside ten minutes suggests guessed or reused credentials. A forgotten password looks similar but usually comes from a known device and ends with ordinary activity.

## Investigate
Compare the device label on the failures and on the success. List what the account opened after the successful sign-in. Check whether any request was denied, because denied requests show intent beyond the account's normal role.

## Contain
Suspend the affected test account with LAB_SUSPEND_TEST_ACCOUNT so new sign-ins are refused. Then remove its live sessions with LAB_REVOKE_TEST_SESSIONS, because suspending an account does not by itself delete the sessions it already opened.

## Verify
Confirm that the account can no longer sign in to the portal, that it has zero active sessions, and that an unrelated account can still sign in. A dashboard label is not proof; use a real request to the portal.

## Roll back
If the account owner proves the activity was theirs, restore the account status from the snapshot and ask them to choose a new passphrase.
