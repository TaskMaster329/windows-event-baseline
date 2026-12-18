"""Add platform (linux/windows) to hosts and baseline_profiles.

Existing WEBA installs are Windows-only: backfill platform=windows so assets
do not disappear into LEBA mode after upgrade.

Revision ID: 007_platform
Revises: 006_host_oac_role
Create Date: 2026-12-18
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "007_platform"
down_revision: Union[str, None] = "006_host_oac_role"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table)}


def _indexes(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {idx["name"] for idx in inspector.get_indexes(table) if idx.get("name")}


def _uniques(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {uc["name"] for uc in inspector.get_unique_constraints(table) if uc.get("name")}


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def upgrade() -> None:
    bind = op.get_bind()
    host_cols = _columns("hosts")
    added_host = False
    if "platform" not in host_cols:
        # Temporary default for NOT NULL add; immediately rewritten to windows.
        op.add_column(
            "hosts",
            sa.Column("platform", sa.String(length=16), nullable=False, server_default="windows"),
        )
        added_host = True
    profile_cols = _columns("baseline_profiles")
    added_profile = False
    if "platform" not in profile_cols:
        op.add_column(
            "baseline_profiles",
            sa.Column("platform", sa.String(length=16), nullable=False, server_default="windows"),
        )
        added_profile = True

    # Backfill empties only. New column uses server_default=windows so all
    # pre-1.8.0 WEBA rows become windows before Linux seed runs.
    bind.execute(sa.text("UPDATE hosts SET platform = 'windows' WHERE platform IS NULL OR btrim(platform) = ''"))
    bind.execute(
        sa.text(
            "UPDATE baseline_profiles SET platform = 'windows' WHERE platform IS NULL OR btrim(platform) = ''"
        )
    )

    # Drop temporary server defaults so ORM/seed set platform explicitly.
    if added_host:
        op.alter_column("hosts", "platform", server_default=None)
    if added_profile:
        op.alter_column("baseline_profiles", "platform", server_default=None)

    uniques = _uniques("hosts")
    if "uq_org_hostname" in uniques:
        op.drop_constraint("uq_org_hostname", "hosts", type_="unique")
    if "uq_org_hostname_platform" not in _uniques("hosts"):
        op.create_unique_constraint(
            "uq_org_hostname_platform",
            "hosts",
            ["organization_id", "hostname_normalized", "platform"],
        )

    indexes = _indexes("hosts")
    if "ix_hosts_platform" not in indexes:
        op.create_index("ix_hosts_platform", "hosts", ["platform"])
    indexes = _indexes("baseline_profiles")
    if "ix_baseline_profiles_platform" not in indexes:
        op.create_index("ix_baseline_profiles_platform", "baseline_profiles", ["platform"])

    # Lineage stamp for UI default platform (windows) on upgraded WEBA installs.
    if "application_settings" in _tables():
        bind.execute(
            sa.text(
                "INSERT INTO application_settings (key, value, updated_at) "
                "VALUES ("
                "  'product_lineage', "
                "  '{\"lineage\": \"weba\", \"default_platform\": \"windows\"}'::json, "
                "  now()"
                ") "
                "ON CONFLICT (key) DO NOTHING"
            )
        )


def downgrade() -> None:
    indexes = _indexes("hosts")
    if "ix_hosts_platform" in indexes:
        op.drop_index("ix_hosts_platform", table_name="hosts")
    indexes = _indexes("baseline_profiles")
    if "ix_baseline_profiles_platform" in indexes:
        op.drop_index("ix_baseline_profiles_platform", table_name="baseline_profiles")

    uniques = _uniques("hosts")
    if "uq_org_hostname_platform" in uniques:
        op.drop_constraint("uq_org_hostname_platform", "hosts", type_="unique")
    if "uq_org_hostname" not in uniques:
        op.create_unique_constraint("uq_org_hostname", "hosts", ["organization_id", "hostname_normalized"])

    if "platform" in _columns("hosts"):
        op.drop_column("hosts", "platform")
    if "platform" in _columns("baseline_profiles"):
        op.drop_column("baseline_profiles", "platform")
