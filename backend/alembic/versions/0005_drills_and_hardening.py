"""mystery drills and self-made attacks, encrypted two-step keys, verdicts on alerts, and sensors that say goodbye"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("lab_runs", sa.Column("config", JSONB, nullable=False, server_default="{}"))
    op.alter_column("lab_runs", "config", server_default=None)
    op.alter_column("users", "totp_secret", type_=sa.String(255), existing_type=sa.String(64))
    op.add_column("incidents", sa.Column("verdict", sa.String(20), nullable=False, server_default=""))
    op.alter_column("incidents", "verdict", server_default=None)
    op.add_column("sensors", sa.Column("stopped_at", sa.DateTime(timezone=True)))
    op.add_column("sensors", sa.Column("silent_since", sa.DateTime(timezone=True)))
    op.add_column("sensors", sa.Column("autostart", sa.Boolean, nullable=False, server_default=sa.false()))
    op.alter_column("sensors", "autostart", server_default=None)


def downgrade() -> None:
    for column in ("autostart", "silent_since", "stopped_at"):
        op.drop_column("sensors", column)
    op.drop_column("incidents", "verdict")
    op.drop_column("lab_runs", "config")
