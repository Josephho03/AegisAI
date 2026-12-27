# 2. Resolved means independently verified

**Problem.** A successful command does not mean the problem is fixed.

**Decision.** A separate verifier re-reads the lab and compares it with a baseline held in another database. For access it signs in as test users, including one who must still have access. Only `VERIFYING` can lead to `RESOLVED`.

**Cost.** Extra requests, and each action needs its own checks. If the verifier is wrong, the result is wrong, which is why the failure path is tested with an injected fault.
