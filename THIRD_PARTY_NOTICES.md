# Third-party notices

AegisAI's own code is MIT licensed. It depends on the projects below, which are installed by package managers and keep their own licenses. This lists direct runtime dependencies; exact versions, including indirect ones, are in `backend/uv.lock` and `frontend/package-lock.json`.

| Component | License |
|---|---|
| FastAPI, Pydantic, pydantic-settings, SQLAlchemy, Alembic, argon2-cffi | MIT |
| Uvicorn, HTTPX, pandas, scikit-learn, joblib | BSD-3-Clause |
| NumPy | BSD-3-Clause and other permissive licenses |
| Psycopg | LGPL-3.0-only (used unmodified as a library) |
| Anthropic Python SDK | Apache-2.0 |
| React, React Router, TanStack Query, React Flow, Recharts | MIT |
| Lucide icons | ISC |
| Marcellus, Hanken Grotesk and IBM Plex Mono fonts | SIL Open Font License 1.1 |
| PostgreSQL, nginx, Python and Node base images | Their respective licenses |

The *Real attack logs* benchmark downloads two samples from loghub when it runs and stores only the counts and source addresses it found: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", ISSRE 2023, <https://github.com/logpai/loghub>.

Runbooks, sample documents and all other data in this repository were written for this project. Names of people and companies are fictional.
