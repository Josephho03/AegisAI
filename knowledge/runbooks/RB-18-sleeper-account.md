---
id: RB-18
title: Account created without a ticket
incident_type: rogue_account
version: 1
---
## Recognize
A new account appears, often with administrator rights and a boring name such as Support, and no ticket asks for it. Intruders create it so they can return after they are found.

## Investigate
Find who created the account and from which address. Check whether it has signed in since. Look for other changes made from the same address.

## Contain
Suspend the account with LAB_SUSPEND_TEST_ACCOUNT and end its sessions with LAB_REVOKE_TEST_SESSIONS. Suspending keeps the account as evidence, which deleting would destroy.

## Verify
Confirm that the account is refused, that it has zero active sessions, and that an unrelated account still signs in.

## Roll back
If a colleague proves that they made the account for a good reason, restore its status from the snapshot and write the missing ticket.

## Prevent
Allow only a few people to create accounts, ask for a ticket every time, and compare the list of accounts with the staff list every week.
