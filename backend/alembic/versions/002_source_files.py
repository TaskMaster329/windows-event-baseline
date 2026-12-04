"""Add multi-CSV source_files metadata to analysis_runs.

Revision ID: 002_source_files
Revises: 001_initial
Create Date: 2026-12-04
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "002_source_files"
down_revision: Union[str, None] = "001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "analysis_runs",
        sa.Column("source_files", sa.JSON(), nullable=False, server_default=sa.text("'[]'::json")),
    )
    op.add_column("analysis_runs", sa.Column("file_count", sa.Integer(), nullable=False, server_default="1"))
    op.alter_column("analysis_runs", "source_files", server_default=None)
    op.alter_column("analysis_runs", "file_count", server_default=None)


def downgrade() -> None:
    op.drop_column("analysis_runs", "file_count")
    op.drop_column("analysis_runs", "source_files")
