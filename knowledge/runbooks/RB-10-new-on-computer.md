---
id: RB-10
title: A new account, open port or startup item on a real computer
incident_type: host_inventory_change
version: 1
scope: live
---
## Recognize
Something exists now that was not there when a person approved this computer: a local account, a port that other computers can reach, or a program that starts by itself. Installing software causes the same thing. Intruders also use these three to keep their access after a password is changed.

## Investigate
Ask whether you or a colleague installed something today. Look at the exact name in the evidence. In Hunt, check the sign-ins to this computer in the hour before it appeared. A new item right after a sign-in from an unknown address is a strong warning.

## Contain
If nobody knows the item, disconnect the computer from the network before you remove anything. For an account, disable it instead of deleting it, so its files stay as evidence. For a port, stop the program that opened it. For a startup item, move the file somewhere safe instead of deleting it.

## Recover
Change the passwords that were used on this computer. Check the approved files for changes, and look for other new items.

## Verify
Choose Check that it worked a minute or two after the change. AegisAI reads a fresh list from the computer and confirms that each item is gone or back to its approved version.

## Roll back
If the item turns out to be yours, choose Accept the change. It becomes part of the approved list and does not raise an alarm again.
