# Security

## Reporting a problem
Please report it privately: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue. Say what you did, what happened and which version you used. Never include real passwords, keys or log data.

This is a portfolio project maintained by one person, so there is no promised response time and no bounty.

## Status
AegisAI has **not had an independent security review**. Automated checks and the author's own tests are not a replacement for one. Do not rely on it to protect a company until that has happened.

| Check | When it runs |
|---|---|
| Permission, policy, tampering and hijack tests | Every push |
| CodeQL code analysis (Python and TypeScript) | Every push and weekly |
| Known vulnerabilities in packages (pip-audit, npm audit) | Every push and weekly |
| Known vulnerabilities in the container images (Trivy) | Every push and weekly |
| Passive web scan of the running console (OWASP ZAP baseline) | Every push and weekly |
| Passwords and keys in the code and its history (Gitleaks) | Every push |

The scans test this project's own code and a console started on the same throwaway machine. Nothing else is ever scanned.

## What a reviewer should look at first
1. `backend/app/policies/gateway.py`: can anything the AI, an event or a runbook says change a decision?
2. `backend/app/recovery/service.py` and `verifier.py`: can a repair run without a fresh approval, or count as verified when it is not?
3. `sensor/aegis_sensor.py`: can the server make a sensor do more than hash and restore the files it was started with?
4. `backend/app/auth/service.py`: sessions, two-step sign-in and resets.
5. `docs/threat-model.md`: the threats considered, and the ones left open.

## Before using it beyond your own computer
- Put it behind HTTPS and set `AEGIS_SECURE_COOKIES=true`.
- Set `AEGIS_DEMO_MODE=false`, create real accounts and require two-step sign-in.
- Turn on the two-person rule for every action that changes something.
- Keep `.env` apart from the backups: its `AEGIS_SECRET_KEY` opens the two-step sign-in keys in them.
- Encrypt the database disk and its backups, and copy the audit log to another system.
- Get the independent review.
