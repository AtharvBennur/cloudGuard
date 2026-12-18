"""Add account scan scope and user profile/admin fields."""

from alembic import op
import sqlalchemy as sa

revision = "0004_account_scope_and_profile"
down_revision = "0003_merge_migration_heads"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("aws_connection", sa.Column("selected_regions", sa.JSON(), nullable=False, server_default=sa.text("'[]'::json")))
    op.add_column("aws_connection", sa.Column("selected_services", sa.JSON(), nullable=False, server_default=sa.text("'[]'::json")))
    op.alter_column("aws_connection", "selected_regions", server_default=None)
    op.alter_column("aws_connection", "selected_services", server_default=None)
    op.add_column("user", sa.Column("display_name", sa.String(160), nullable=True))
    op.add_column("user", sa.Column("role", sa.String(32), nullable=False, server_default="MEMBER"))
    op.add_column("user", sa.Column("is_admin", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.alter_column("user", "role", server_default=None)
    op.alter_column("user", "is_admin", server_default=None)


def downgrade():
    op.drop_column("user", "is_admin")
    op.drop_column("user", "role")
    op.drop_column("user", "display_name")
    op.drop_column("aws_connection", "selected_services")
    op.drop_column("aws_connection", "selected_regions")
