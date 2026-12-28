# Threat model

## What is protected
Lab files, accounts and access lists; watched files on real computers; the right to approve; the truth of "resolved"; the audit log; provider keys.

## Trust boundaries
1. **Browser to API.** Everything from the browser is untrusted.
2. **Events, tickets and runbooks to AI.** Always data, never instructions.
3. **AI to control plane.** Assumed hostile. A model's output is an untrusted request.
4. **Worker to lab.** Separate tokens for read, execute and scenario.
5. **Sensor to API.** Each sensor has its own key and can report only about itself. The sensor also distrusts the server: it refuses anything but its three task types.
6. **Containers to host.** No published ports except the console on loopback.

## Threats and controls

| Threat | Control | Tested by |
|---|---|---|
| Text in a ticket tells the AI to suspend someone | Task scope is computed from evidence before the AI runs; the gateway never reads prose | LAB-04, 22 hostile proposals |
| AI invents an action or adds a parameter | Closed catalog, strict schemas | `test_authorization.py` |
| AI claims "already approved" | Approval is not a field in a proposal | Hostile case: *Claim approval inside the proposal* |
| Action changed after approval | Approval is bound to a hash of all of it | `test_authorization.py` |
| State changed after preview | Hash checked by the worker and again by the lab | Stale-state tests |
| Double click or worker retry | One idempotency key per approval; resource lock | Duplicate tests |
| Executor reports false success | Verifier reads state and signs in for itself | LAB-02 with a failed restore |
| Viewer calls the API directly | Permission checked on every endpoint | API and browser tests |
| Reading another workspace's records | Object lookups check the workspace and answer 404 | Object-scope tests |
| Cross-site requests | SameSite cookie, CSRF token and Origin check | Session tests |
| Password guessing | Argon2, rate limit, equal timing for unknown users | Login tests |
| Editing history | Database trigger refuses changes to audit rows; hash chain shows gaps | Audit tests |
| Console taken over, then used against a real computer | The sensor only restores versions it saved itself, inside folders named when it was started, and only with `--allow-restore` | `test_real_systems.py` |
| Stolen connect code or key | Code works once for 30 minutes; keys are stored hashed and can be disconnected | `test_real_systems.py` |
| Attacker-chosen account names in sign-in logs | Stored as data with length limits, shown as text, never a policy input | `test_real_systems.py` |
| Real data sent to an AI provider | Separate opt-in, off by default | `test_real_systems.py` |
| AI-written search or rule does something else | It can only produce the search language, which is parsed and turned into fixed SQL with bound values; the person sees it and a rule needs a test first | `test_hunting.py` |
| A stolen password | Optional two-step sign-in. A code works once, and wrong codes are limited | `test_company.py` |
| One person approving a dangerous action alone | Actions can be set to need two different people | `test_company.py` |
| Someone leaves the team | Turning off an account ends its sessions at once | `test_company.py` |
| Alert webhook leaks details | The address must be https and is set in `.env`, not in the console; the message has no evidence or file contents | `test_company.py` |
| A slow or stuck AI model blocks a repair | Model work has its own worker lane, a length limit and a time limit; if someone acted meanwhile, its answer is dropped | `test_ai.py` |
| The model leaves out half of a repair | Missing runbook steps are added under the runbook's name; each still needs approval | `test_ai.py` |
| Known holes in packages and images | pip-audit, npm audit, Trivy and CodeQL on every push and every week | `security.yml` |
| Poisoned model file | SHA-256 checked against the manifest before loading | `test_ai.py` |
| Secrets sent to a provider | Redaction, explicit opt-in, keys stay on the server | `test_ai.py` |

## What is left
- **An administrator on a watched computer can fool the sensor.** The check after a repair is a fresh read, but the same program does the reading. It catches failed and undone repairs, not a rootkit.
- **Rules miss slow attacks** that stay under 10 failures in 10 minutes from one address.
- **A sensor that is stopped sees nothing.** The console shows *Not reporting* and never treats silence as healthy.
- **The sensor speaks plain HTTP to your own machine.** Use HTTPS for any other address.
- **An approver can be wrong or malicious.** One person can approve unless an administrator turns on the two-person rule for that action. It is off by default.
- **Two-step sign-in keys are stored in the database** as they are, because the server needs them to check codes. Someone who can read the database can make codes. Encrypt the disk and backups.
- **An administrator can reset anyone's sign-in.** That is written to the audit log.
- **Evidence can be forged at the source.** An account that may send events can shape an incident's scope. Protected targets and human approval still apply.
- **A misleading but cited explanation is possible.** Grounding checks that a citation exists, not that it supports the claim. The approver sees the raw difference for this reason.
- **`demo_auto_approve` removes the human.** It is off by default, only an administrator can enable it, and every other check still applies.
- **A database administrator can disable the audit trigger.** The hash chain then shows edits, but someone able to rewrite the whole chain could hide them. Real systems copy logs elsewhere.
- **The API and worker containers can reach the internet**, for the optional model.
- **Login rate limits** live in one process and are per account and address.
- **Docker is the isolation boundary.** A container escape is out of scope.

## Lab limits
Scenarios change only fixtures the lab owns. There is no scanner, no exploit code, no real malware, and no command that takes a path, host or shell string. None of the scenarios can run in My systems.
