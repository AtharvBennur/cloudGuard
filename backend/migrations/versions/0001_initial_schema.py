"""Initial CloudGuard schema."""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("organization", sa.Column("id", sa.String(36), primary_key=True), sa.Column("name", sa.String(160), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("user", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organization.id"), nullable=False), sa.Column("email", sa.String(255), nullable=False), sa.Column("password_hash", sa.String(255), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_user_email", "user", ["email"], unique=True)
    op.create_index("ix_user_organization_id", "user", ["organization_id"])
    op.create_table("aws_connection", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organization.id"), nullable=False), sa.Column("created_by", sa.String(36), sa.ForeignKey("user.id"), nullable=False), sa.Column("name", sa.String(120), nullable=False), sa.Column("account_id", sa.String(12), nullable=False), sa.Column("role_arn", sa.String(512), nullable=False), sa.Column("region", sa.String(32), nullable=False), sa.Column("external_id", sa.String(128), nullable=False), sa.Column("status", sa.String(32), nullable=False), sa.Column("last_error", sa.Text), sa.Column("last_verified_at", sa.DateTime(timezone=True)), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_aws_connection_organization_id", "aws_connection", ["organization_id"])
    op.create_table("scan", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organization.id"), nullable=False), sa.Column("connection_id", sa.String(36), sa.ForeignKey("aws_connection.id"), nullable=False), sa.Column("status", sa.String(24), nullable=False), sa.Column("progress", sa.Integer, nullable=False), sa.Column("stage", sa.String(80), nullable=False), sa.Column("score", sa.Integer), sa.Column("error", sa.Text), sa.Column("started_at", sa.DateTime(timezone=True)), sa.Column("completed_at", sa.DateTime(timezone=True)), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_scan_organization_id", "scan", ["organization_id"]); op.create_index("ix_scan_connection_id", "scan", ["connection_id"])
    op.create_table("finding", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organization.id"), nullable=False), sa.Column("scan_id", sa.String(36), sa.ForeignKey("scan.id"), nullable=False), sa.Column("rule_id", sa.String(40), nullable=False), sa.Column("title", sa.String(255), nullable=False), sa.Column("description", sa.Text, nullable=False), sa.Column("severity", sa.String(16), nullable=False), sa.Column("service", sa.String(48), nullable=False), sa.Column("resource_type", sa.String(80), nullable=False), sa.Column("resource_id", sa.String(512), nullable=False), sa.Column("resource_arn", sa.String(1024)), sa.Column("account_id", sa.String(12), nullable=False), sa.Column("region", sa.String(32), nullable=False), sa.Column("remediation", sa.Text, nullable=False), sa.Column("status", sa.String(24), nullable=False), sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False))
    for name in ("organization_id", "scan_id", "rule_id", "severity", "service", "status"): op.create_index(f"ix_finding_{name}", "finding", [name])
    op.create_table("audit_log", sa.Column("id", sa.String(36), primary_key=True), sa.Column("organization_id", sa.String(36), sa.ForeignKey("organization.id"), nullable=False), sa.Column("actor_id", sa.String(36), sa.ForeignKey("user.id")), sa.Column("action", sa.String(80), nullable=False), sa.Column("resource_type", sa.String(80)), sa.Column("resource_id", sa.String(512)), sa.Column("metadata_json", sa.JSON), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_audit_log_organization_id", "audit_log", ["organization_id"])


def downgrade():
    op.drop_table("audit_log"); op.drop_table("finding"); op.drop_table("scan"); op.drop_table("aws_connection"); op.drop_index("ix_user_organization_id", table_name="user"); op.drop_index("ix_user_email", table_name="user"); op.drop_table("user"); op.drop_table("organization")
