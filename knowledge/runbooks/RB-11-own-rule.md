---
id: RB-11
title: Your own rule or a watchlist entry matched
incident_type: rule_match
version: 1
scope: live
---
## Recognize
A rule that your team wrote reached its limit, or an address, account or file hash on your watchlist appeared again. The incident shows which rule it was and how many events it counted.

## Investigate
Open the evidence, then search the same address or account in Hunt over a longer time. Compare with what the rule was written to find. If the rule often fires for harmless reasons, raise its limit or exclude the known source.

## Contain
AegisAI does not act on a custom rule by itself. Use the runbook that fits what you found: password guessing, a break-in, a changed file or something new on the computer.

## Verify
Choose Check that it worked once ten minutes have passed. AegisAI runs the same search again and confirms that nothing new matched in that time.

## Roll back
If the rule was wrong, dismiss the incident with that reason and change the rule. The old version stays in the audit trail.
