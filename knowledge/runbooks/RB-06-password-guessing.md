---
id: RB-06
title: Password guessing against a real computer
incident_type: login_attack
version: 1
scope: live
---
## Recognize
Many failed sign-ins from one address within ten minutes, often with common names such as root, admin or test. If none of them worked, nobody is in yet. A program with an old saved password can look the same, but it usually tries a single account name.

## Investigate
Look at the source address and the account names in the evidence. Decide whether the address belongs to you, a colleague or a device you own. Check whether this computer needs to accept sign-ins from the internet at all.

## Contain
Block the address or close remote sign-in in your router or the computer's firewall. AegisAI recommends this step but never changes a firewall for you, because a wrong rule can lock you out. If you use SSH, turn off password sign-in and use keys.

## Verify
Wait until ten minutes have passed without new attempts, then choose Check that it worked. AegisAI confirms that the computer still reports, that the attempts from that address stopped, and that nobody signed in from it.

## Roll back
If you blocked an address by mistake, remove the firewall rule you added.
