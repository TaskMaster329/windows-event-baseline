"""Add hosts.siem_host_ip for SIEM queries.

Revision ID: 005_host_siem_ip
Revises: 004_organization_fields
Create Date: 2026-12-09
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "005_host_siem_ip"
down_revision: Union[str, None] = "004_organization_fields"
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
    if "siem_host_ip" not in cols:
        op.add_column("hosts", sa.Column("siem_host_ip", sa.String(length=64), nullable=True))


def downgrade() -> None:
    cols = _columns("hosts")
    if "siem_host_ip" in cols:
        op.drop_column("hosts", "siem_host_ip")
