# 3. Split lab credentials

**Problem.** The API is the part most exposed to attack.

**Decision.** The lab has separate read, execute and scenario tokens. The API holds only the read token. The worker holds all three and re-authorizes before each change.

**Cost.** Actions run asynchronously, so the console waits for a job. An attacker who takes over the API can still write to the database, including approvals, so this narrows the exposure and does not remove it.
