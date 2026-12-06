"""Make documents.data nullable so soft-delete can wipe file bytes

Revision ID: 0002_nullable_data
Revises: 0001_initial
Create Date: 2026-12-06
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_nullable_data"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("documents", "data", existing_type=sa.LargeBinary(), nullable=True)


def downgrade() -> None:
    op.alter_column("documents", "data", existing_type=sa.LargeBinary(), nullable=False)
