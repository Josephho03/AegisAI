---
id: RB-17
title: Payment page loads an unapproved script
incident_type: web_skimmer
version: 1
---
## Recognize
The payment page contains a script from an address that is not in its approved copy. The page still works. The script reads what customers type and sends it to a stranger.

## Investigate
Compare the page with its approved copy line by line. Note the address of the new script and when it appeared, because every payment since then is affected.

## Repair
Replace the page with its approved copy using LAB_RESTORE_APPROVED_PAGE and the registered baseline identifier. This ends the theft at once.

## Verify
Fetch the page the way a customer's browser does and confirm that it loads only approved scripts. Compare its hash with the approved hash.

## Roll back
The replaced page is kept in a snapshot. Keep it as evidence even when no rollback is needed.

## Prevent
Tell the browser which script addresses are allowed (a content security policy) and check the page after every release. Customers who paid while the script was there must be told.
