---
id: RB-14
title: Sign-in prompt accepted after many refusals
incident_type: mfa_fatigue
version: 1
---
## Recognize
A phone receives many sign-in prompts in a few minutes. All are refused until one is accepted. The intruder already knows the password and is wearing the owner down.

## Investigate
Count the refused prompts and compare the address of the accepted sign-in with the owner's usual one. Ask the owner whether someone claiming to be the help desk told them to accept.

## Contain
Suspend the account with LAB_SUSPEND_TEST_ACCOUNT and end its sessions with LAB_REVOKE_TEST_SESSIONS. The password must be treated as stolen.

## Verify
Confirm that the account is refused, that it has zero active sessions, and that an unrelated account still signs in.

## Roll back
After the owner has a new password and knows never to accept an unexpected prompt, restore the account status from the snapshot.

## Prevent
Use prompts that ask the person to type a number shown on the sign-in screen, or security keys. Stop sending prompts after a few refusals.
