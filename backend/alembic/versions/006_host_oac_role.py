"""Add hosts.oac_role for OAC domain applicability.

Revision ID: 006_host_oac_role
Revises: 005_host_siem_ip
Create Date: 2026-12-16
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "006_host_oac_role"
down_revision: Union[str, None] = "005_host_siem_ip"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table)}


def upgrade() -> None:
    cols = _columns("hosts")
    if "oac_role" not in cols:
        op.add_column("hosts", sa.Column("oac_role", sa.String(length=32), nullable=True))


def downgrade() -> None:
    cols = _columns("hosts")
    if "oac_role" in cols:
        op.drop_column("hosts", "oac_role")
