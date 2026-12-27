"""audit events are append-only: the database refuses UPDATE and DELETE"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION audit_append_only() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$ LANGUAGE plpgsql;
        CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION audit_append_only();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER audit_no_change ON audit_events; DROP FUNCTION audit_append_only();")
