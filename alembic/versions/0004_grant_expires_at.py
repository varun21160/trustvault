"""Add expires_at to grants for server-side share expiry

Revision ID: 0004_grant_expires_at
Revises: 0003_audit_immutability
Create Date: 2026-12-06
"""

from alembic import op
import sqlalchemy as sa

revision = "0004_grant_expires_at"
down_revision = "0003_audit_immutability"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("grants", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("grants", "expires_at")
