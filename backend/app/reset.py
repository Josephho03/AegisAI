"""Restore the lab to its approved state: python -m app.reset"""

from .audit.service import system_actor
from .db import session_factory
from .incidents.orchestrator import reset_lab
from .seed import WORKSPACE

if __name__ == "__main__":
    with session_factory()() as db:
        reset_lab(db, system_actor("make reset", WORKSPACE))
        db.commit()
    print("Lab restored. Audit history is kept.")
