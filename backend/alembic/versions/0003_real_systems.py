"""real computers and repositories, a workspace per session, and the first-login guide"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("users", sa.Column("guide_seen_at", TS))
    op.add_column("assets", sa.Column("posture", JSONB, nullable=False, server_default="{}"))
    op.alter_column("assets", "posture", server_default=None)
    op.add_column("sessions", sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id")))
    op.execute("UPDATE sessions s SET workspace_id = (SELECT min(m.workspace_id) FROM memberships m WHERE m.user_id = s.user_id)")
    op.execute("DELETE FROM sessions WHERE workspace_id IS NULL")
    op.alter_column("sessions", "workspace_id", nullable=False)
    op.create_table(
        "sensors",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False, index=True),
        sa.Column("asset_id", sa.String(64), sa.ForeignKey("assets.id"), nullable=False, unique=True),
        sa.Column("enroll_hash", sa.String(64), unique=True),
        sa.Column("enroll_expires_at", TS),
        sa.Column("key_hash", sa.String(64), unique=True),
        sa.Column("platform", sa.String(40), nullable=False),
        sa.Column("version", sa.String(20), nullable=False),
        sa.Column("folders", JSONB, nullable=False),
        sa.Column("allow_restore", sa.Boolean, nullable=False),
        sa.Column("sources", JSONB, nullable=False),
        sa.Column("last_seen", TS),
        sa.Column("scanned_at", TS),
        sa.Column("revoked", sa.Boolean, nullable=False),
        sa.Column("created_by", sa.String(200), nullable=False),
        sa.Column("created_at", TS, nullable=False))
    op.create_table(
        "host_files",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("workspace_id", sa.String(64), sa.ForeignKey("workspaces.id"), nullable=False, index=True),
        sa.Column("sensor_id", sa.String(64), sa.ForeignKey("sensors.id"), nullable=False, index=True),
        sa.Column("asset_id", sa.String(64), sa.ForeignKey("assets.id"), nullable=False, index=True),
        sa.Column("path", sa.Text, nullable=False),
        sa.Column("live_hash", sa.String(64)),
        sa.Column("size", sa.Integer, nullable=False),
        sa.Column("restorable", sa.Boolean, nullable=False),
        sa.Column("baseline_id", sa.String(64), sa.ForeignKey("baselines.id")),
        sa.Column("approved_hash", sa.String(64)),
        sa.Column("observed_at", TS, nullable=False),
        sa.UniqueConstraint("sensor_id", "path", name="host_file_path_unique"))
    op.create_table(
        "sensor_tasks",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("sensor_id", sa.String(64), sa.ForeignKey("sensors.id"), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("payload", JSONB, nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=False, unique=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("result", JSONB, nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("finished_at", TS))
    op.create_index("ix_sensor_tasks_queue", "sensor_tasks", ["sensor_id", "status"])


def downgrade() -> None:
    for table in ("sensor_tasks", "host_files", "sensors"):
        op.drop_table(table)
    op.drop_column("sessions", "workspace_id")
    op.drop_column("assets", "posture")
    op.drop_column("users", "guide_seen_at")
