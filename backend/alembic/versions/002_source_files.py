"""Add multi-CSV source_files metadata to analysis_runs.

Revision ID: 002_source_files
Revises: 001_initial
Create Date: 2026-12-04

Idempotent: 001_initial uses Base.metadata.create_all() against the *current*
models, so fresh installs already have these columns. Re-adding them must no-op.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "002_source_files"
down_revision: Union[str, None] = "001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table)}


def upgrade() -> None:
    cols = _columns("analysis_runs")
    if "source_files" not in cols:
        op.add_column(
            "analysis_runs",
            sa.Column("source_files", sa.JSON(), nullable=False, server_default=sa.text("'[]'::json")),
        )
        op.alter_column("analysis_runs", "source_files", server_default=None)
    if "file_count" not in cols:
        op.add_column(
            "analysis_runs",
            sa.Column("file_count", sa.Integer(), nullable=False, server_default="1"),
        )
        op.alter_column("analysis_runs", "file_count", server_default=None)


def downgrade() -> None:
    cols = _columns("analysis_runs")
    if "file_count" in cols:
        op.drop_column("analysis_runs", "file_count")
    if "source_files" in cols:
        op.drop_column("analysis_runs", "source_files")
