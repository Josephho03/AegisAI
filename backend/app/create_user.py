"""Add a real account, for use without the demo accounts: python -m app.create_user you@example.com admin"""

from __future__ import annotations

import getpass
import sys

from sqlalchemy import select

from .auth.service import ROLE_PERMISSIONS, hasher
from .db import session_factory
from .models import Membership, User, Workspace
from .util import new_id


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[2] not in ROLE_PERMISSIONS or "@" not in sys.argv[1]:
        sys.exit(f"Usage: python -m app.create_user EMAIL ROLE   (roles: {', '.join(ROLE_PERMISSIONS)})")
    email, role = sys.argv[1].strip().lower(), sys.argv[2]
    password = getpass.getpass("Password (12 characters or more): ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    if len(password) < 12:
        sys.exit("The password needs at least 12 characters.")
    with session_factory()() as db:
        if db.scalar(select(User.id).where(User.email == email)):
            sys.exit("That account already exists.")
        user = User(id=new_id("usr"), email=email, name=email.split("@")[0], password_hash=hasher.hash(password))
        db.add(user)
        db.flush()
        for workspace in db.scalars(select(Workspace.id)):
            db.add(Membership(user_id=user.id, workspace_id=workspace, role=role))
        db.commit()
    print(f"Created {email} as {role}.")


if __name__ == "__main__":
    main()
