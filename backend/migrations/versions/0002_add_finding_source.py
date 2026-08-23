"""Add source tag to CloudGuard findings."""

from alembic import op
import sqlalchemy as sa

revision = "0002_add_finding_source"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "finding",
        sa.Column("source", sa.String(32), nullable=False, server_default="CLOUDGUARD_NATIVE"),
    )
    op.alter_column("finding", "source", server_default=None)


def downgrade():
    op.drop_column("finding", "source")
