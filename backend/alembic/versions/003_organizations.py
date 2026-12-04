"""Organizations, users, memberships; scope hosts by organization.

Revision ID: 003_organizations
Revises: 002_source_files
Create Date: 2026-12-04
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "003_organizations"
down_revision: Union[str, None] = "002_source_files"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_table(name: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return name in inspector.get_table_names()


def _column_names(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table)}


def _index_names(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {idx["name"] for idx in inspector.get_indexes(table) if idx["name"]}


def _unique_constraint_names(table: str) -> set[str]:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if table not in inspector.get_table_names():
        return set()
    return {uc["name"] for uc in inspector.get_unique_constraints(table) if uc["name"]}


def upgrade() -> None:
    if not _has_table("organizations"):
        op.create_table(
            "organizations",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("slug", sa.String(length=64), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    if not _has_table("users"):
        op.create_table(
            "users",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("email", sa.String(length=255), nullable=False),
            sa.Column("full_name", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("password_hash", sa.String(length=255), nullable=False),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("is_superadmin", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    if not _has_table("org_memberships"):
        op.create_table(
            "org_memberships",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("organization_id", sa.String(length=36), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role", sa.String(length=32), nullable=False, server_default="analyst"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("organization_id", "user_id", name="uq_org_user"),
        )
        op.create_index("ix_org_memberships_organization_id", "org_memberships", ["organization_id"])
        op.create_index("ix_org_memberships_user_id", "org_memberships", ["user_id"])

    cols = _column_names("hosts")
    if "organization_id" not in cols:
        # Ensure a default organization exists for backfill.
        op.execute(
            sa.text(
                """
                INSERT INTO organizations (id, name, slug, created_at)
                SELECT '00000000-0000-4000-8000-000000000001', 'Default Organization', 'default', CURRENT_TIMESTAMP
                WHERE NOT EXISTS (SELECT 1 FROM organizations WHERE slug = 'default')
                """
            )
        )
        op.add_column("hosts", sa.Column("organization_id", sa.String(length=36), nullable=True))
        op.execute(
            sa.text(
                """
                UPDATE hosts
                SET organization_id = (
                    SELECT id FROM organizations WHERE slug = 'default' ORDER BY created_at LIMIT 1
                )
                WHERE organization_id IS NULL
                """
            )
        )
        op.alter_column("hosts", "organization_id", nullable=False)
        op.create_foreign_key(
            "fk_hosts_organization_id",
            "hosts",
            "organizations",
            ["organization_id"],
            ["id"],
            ondelete="CASCADE",
        )
        op.create_index("ix_hosts_organization_id", "hosts", ["organization_id"])

    # Drop global hostname uniqueness if present; hosts are unique per organization.
    for name in list(_unique_constraint_names("hosts")):
        if "hostname" in name.lower():
            try:
                op.drop_constraint(name, "hosts", type_="unique")
            except Exception:
                pass
    for name in list(_index_names("hosts")):
        if name and "hostname_normalized" in name and "org" not in name:
            # Keep non-unique index if needed; drop unique indexes on hostname alone.
            try:
                op.drop_index(name, table_name="hosts")
            except Exception:
                pass

    if "uq_org_hostname" not in _unique_constraint_names("hosts"):
        try:
            op.create_unique_constraint("uq_org_hostname", "hosts", ["organization_id", "hostname_normalized"])
        except Exception:
            pass
    if "ix_hosts_org_hostname" not in _index_names("hosts"):
        try:
            op.create_index("ix_hosts_org_hostname", "hosts", ["organization_id", "hostname_normalized"])
        except Exception:
            pass
    if "ix_hosts_hostname_normalized" not in _index_names("hosts"):
        try:
            op.create_index("ix_hosts_hostname_normalized", "hosts", ["hostname_normalized"])
        except Exception:
            pass


def downgrade() -> None:
    # Keep data; only drop new FK uniqueness if needed. Full reverse is lossy for multi-org.
    pass
