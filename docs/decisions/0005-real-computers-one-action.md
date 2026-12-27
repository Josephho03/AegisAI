# 5. One action on real computers

**Problem.** A lab proves the idea but protects nobody. A tool that can change real computers is itself a target.

**Decision.** A small sensor calls out to the console. It can do one change: put back an approved version of a watched file from its own saved copy. That needs a flag on the computer and a person's approval each time. Everything else is written steps for a person, followed by a check.

**Rejected.** Remote commands (one stolen login would own every machine). Uploading file contents for restore (the console would hold everyone's secrets). Automatic account locking (an attacker could use it to lock people out). Mounting the host into Docker (breaks isolation).

**Cost.** Less automation than commercial tools, and the check after a repair relies on the same sensor reading the disk again.
