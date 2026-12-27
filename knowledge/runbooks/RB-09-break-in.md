---
id: RB-09
title: A sign-in worked after repeated failures
incident_type: host_account_compromise
version: 1
scope: live
---
## Recognize
Several wrong passwords from one address, then a successful sign-in from the same address within ten minutes. Mistyping your own password looks similar, so the address and the time matter.

## Investigate
Ask the owner of the account whether it was them. Compare the address with the ones they normally use. If they do not recognize it, treat the account as taken over.

## Contain
From a different, trusted device, change the password of that account. End its open sessions, or restart the computer. Block the address in your firewall. If the computer holds anything sensitive, disconnect it from the network first.

## Recover
Turn on two-step sign-in where you can. Check for new user accounts, new scheduled tasks and changed files. Change other passwords that were stored on or typed into that computer.

## Verify
Choose Check that it worked once ten minutes have passed. AegisAI confirms that the computer still reports and that there were no sign-ins or attempts from that address in that time.

## Roll back
If the owner confirms the sign-in was theirs, dismiss the incident with that reason.
