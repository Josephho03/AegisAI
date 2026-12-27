"""two-step sign-in, team accounts, your own rules, a watchlist, saved searches, ownership and computer inventory"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def _workspace() -> sa.Column:
    return sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False, index=True)


def upgrade() -> None:
    op.add_column("users", sa.Column("must_change_password", sa.Boolean, nullable=False, server_default=sa.false()))
    op.add_column("users", sa.Column("totp_secret", sa.String(64)))
    op.add_column("users", sa.Column("totp_enabled_at", TS))
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger))
    op.add_column("users", sa.Column("recovery_hashes", JSONB, nullable=False, server_default="[]"))
    op.add_column("users", sa.Column("last_login_at", TS))
    op.add_column("sessions", sa.Column("client", sa.String(200), nullable=False, server_default=""))
    op.add_column("incidents", sa.Column("assignee_id", sa.String(64), sa.ForeignKey("users.id")))
    op.add_column("sensors", sa.Column("inventory", JSONB, nullable=False, server_default="{}"))
    op.add_column("sensors", sa.Column("inventory_at", TS))
    op.add_column("sensors", sa.Column("approved_inventory", JSONB))
    for table, column in (("users", "must_change_password"), ("users", "recovery_hashes"), ("sessions", "client"), ("sensors", "inventory")):
        op.alter_column(table, column, server_default=None)
    op.create_table(
        "detection_rules",
        sa.Column("id", sa.String(64), primary_key=True),
        _workspace(),
        sa.Column("number", sa.Integer, nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("query", sa.Text, nullable=False),
        sa.Column("group_by", sa.String(20), nullable=False),
        sa.Column("threshold", sa.Integer, nullable=False),
        sa.Column("window_minutes", sa.Integer, nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("technique", sa.String(20)),
        sa.Column("opens_incident", sa.Boolean, nullable=False),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("created_by", sa.String(200), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("updated_at", TS, nullable=False),
        sa.UniqueConstraint("workspace_id", "number", name="rule_number_unique"))
    op.create_table(
        "indicators",
        sa.Column("id", sa.String(64), primary_key=True),
        _workspace(),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("value", sa.String(200), nullable=False),
        sa.Column("note", sa.Text, nullable=False),
        sa.Column("created_by", sa.String(200), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.UniqueConstraint("workspace_id", "kind", "value", name="indicator_unique"))
    op.create_table(
        "saved_hunts",
        sa.Column("id", sa.String(64), primary_key=True),
        _workspace(),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("query", sa.Text, nullable=False),
        sa.Column("created_by", sa.String(200), nullable=False),
        sa.Column("created_at", TS, nullable=False))


def downgrade() -> None:
    for table in ("saved_hunts", "indicators", "detection_rules"):
        op.drop_table(table)
    for table, columns in (("sensors", ("approved_inventory", "inventory_at", "inventory")), ("incidents", ("assignee_id",)), ("sessions", ("client",)),
                           ("users", ("last_login_at", "recovery_hashes", "totp_last_step", "totp_enabled_at", "totp_secret", "must_change_password"))):
        for column in columns:
            op.drop_column(table, column)
