# Third-party notices

AegisAI's own code is MIT licensed. It depends on the projects below, which are installed by package managers and keep their own licenses. This lists direct runtime dependencies; exact versions, including indirect ones, are in `backend/uv.lock` and `frontend/package-lock.json`.

| Component | License |
|---|---|
| FastAPI, Pydantic, pydantic-settings, SQLAlchemy, Alembic, argon2-cffi | MIT |
| Uvicorn, HTTPX, pandas, scikit-learn, joblib, segno | BSD-3-Clause |
| NumPy | BSD-3-Clause and other permissive licenses |
| Psycopg | LGPL-3.0-only (used unmodified as a library) |
| Anthropic Python SDK | Apache-2.0 |
| React, React Router, TanStack Query, React Flow, Recharts | MIT |
| Lucide icons | ISC |
| Saira, Hanken Grotesk and IBM Plex Mono fonts | SIL Open Font License 1.1 |
| PostgreSQL, nginx, Python and Node base images | Their respective licenses |

The *Real attack logs* benchmark downloads two samples from loghub when it runs. It stores the counts and source addresses it found, and a timeline of the sign-in attempts for the replay on the live wall, where the last part of each address is hidden: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", ISSRE 2023, <https://github.com/logpai/loghub>.

Technique names, IDs and tactics are from MITRE ATT&CK® version 20.2 and MITRE ATLAS™ version 5.6.0. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

Runbooks, sample documents and all other data in this repository were written for this project. Names of people and companies are fictional.
