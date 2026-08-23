"""Add per-service scan coverage records."""
from alembic import op
import sqlalchemy as sa

revision = "0002_scan_coverage"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "scan_coverage",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("scan_id", sa.String(36), sa.ForeignKey("scan.id"), nullable=False),
        sa.Column("account_id", sa.String(12), nullable=False),
        sa.Column("region", sa.String(32), nullable=False),
        sa.Column("service", sa.String(48), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("resources_discovered", sa.Integer, nullable=False),
        sa.Column("resources_scanned", sa.Integer, nullable=False),
        sa.Column("findings_created", sa.Integer, nullable=False),
        sa.Column("error_code", sa.String(80)),
        sa.Column("error_message", sa.Text),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_scan_coverage_scan_id", "scan_coverage", ["scan_id"])
    op.create_index("ix_scan_coverage_account_id", "scan_coverage", ["account_id"])
    op.create_index("ix_scan_coverage_service", "scan_coverage", ["service"])


def downgrade():
    op.drop_table("scan_coverage")