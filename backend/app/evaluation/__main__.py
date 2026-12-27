"""Run every benchmark once and store the results: python -m app.evaluation [kind ...]"""

from __future__ import annotations

import logging
import sys

from ..db import session_factory
from ..seed import WORKSPACE
from .service import KINDS, create, run_evaluation


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    kinds = sys.argv[1:] or list(KINDS)
    unknown = set(kinds) - set(KINDS)
    if unknown:
        print(f"Unknown benchmark: {', '.join(sorted(unknown))}. Choose from {', '.join(KINDS)}")
        return 2
    failed = 0
    with session_factory()() as db:
        for kind in kinds:
            row = create(db, WORKSPACE, kind, {"seeds": 5})
            db.commit()
            row = run_evaluation(db, row.id)
            print(f"{kind}: {row.status} {row.error or ''}".rstrip())
            failed += row.status != "completed"
    return int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
