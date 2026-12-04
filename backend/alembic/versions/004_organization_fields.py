"""Add organization description, is_active, updated_at.

Revision ID: 004_organization_fields
Revises: 003_organizations
Create Date: 2026-12-04
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "004_organization_fields"
down_revision: Union[str, None] = "003_organizations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table)}


def upgrade() -> None:
    cols = _columns("organizations")
    if "description" not in cols:
        op.add_column("organizations", sa.Column("description", sa.Text(), nullable=False, server_default=""))
        op.alter_column("organizations", "description", server_default=None)
    if "is_active" not in cols:
        op.add_column("organizations", sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()))
        op.alter_column("organizations", "is_active", server_default=None)
    if "updated_at" not in cols:
        op.add_column("organizations", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))
        op.execute(sa.text("UPDATE organizations SET updated_at = created_at WHERE updated_at IS NULL"))
        op.alter_column("organizations", "updated_at", nullable=False)


def downgrade() -> None:
    cols = _columns("organizations")
    if "updated_at" in cols:
        op.drop_column("organizations", "updated_at")
    if "is_active" in cols:
        op.drop_column("organizations", "is_active")
    if "description" in cols:
        op.drop_column("organizations", "description")
