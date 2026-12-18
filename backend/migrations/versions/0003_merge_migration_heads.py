"""Merge the finding source and scan coverage migration branches."""

revision = "0003_merge_migration_heads"
down_revision = (
    "0002_add_finding_source",
    "0002_scan_coverage",
)
branch_labels = None
depends_on = None


def upgrade():
    pass


def downgrade():
    pass
