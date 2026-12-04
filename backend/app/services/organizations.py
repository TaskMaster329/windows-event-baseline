"""Organization lifecycle: list, create, update, deactivate, stats."""

from __future__ import annotations

import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.models import Host, Organization, OrgMembership, User, new_id, utcnow

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")


def normalize_slug(slug: str) -> str:
    value = (slug or "").strip().lower().replace(" ", "-")
    value = re.sub(r"[^a-z0-9-]+", "-", value)
    value = re.sub(r"-{2,}", "-", value).strip("-")
    return value[:64]


def validate_slug(slug: str) -> str:
    value = normalize_slug(slug)
    if not value or not _SLUG_RE.match(value):
        raise ValueError("Slug: латиница, цифры и дефис (2–64 символа).")
    return value


def organization_stats(db: Session, organization_id: str) -> dict:
    member_count = db.scalar(
        select(func.count()).select_from(OrgMembership).where(OrgMembership.organization_id == organization_id)
    )
    host_count = db.scalar(select(func.count()).select_from(Host).where(Host.organization_id == organization_id))
    return {"member_count": int(member_count or 0), "host_count": int(host_count or 0)}


def serialize_organization(
    org: Organization,
    *,
    role: str | None = None,
    stats: dict | None = None,
) -> dict:
    payload = {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "description": org.description or "",
        "is_active": bool(org.is_active),
        "created_at": org.created_at,
        "updated_at": org.updated_at,
    }
    if role is not None:
        payload["role"] = role
    if stats is not None:
        payload.update(stats)
    return payload


def get_organization(db: Session, organization_id: str) -> Organization:
    org = db.get(Organization, organization_id)
    if org is None:
        raise ValueError("Организация не найдена.")
    return org


def list_organizations_for_user(
    db: Session,
    user: User | None,
    *,
    is_superadmin: bool = False,
    include_inactive: bool = False,
) -> list[dict]:
    role_by_id: dict[str, str] = {}
    if is_superadmin or user is None:
        stmt = select(Organization).order_by(Organization.name)
        if not include_inactive:
            stmt = stmt.where(Organization.is_active.is_(True))
        orgs = list(db.scalars(stmt).all())
        if user is not None:
            for membership in user.memberships:
                role_by_id[membership.organization_id] = membership.role
        return [
            serialize_organization(
                org,
                role=role_by_id.get(org.id, "owner" if is_superadmin else None),
                stats=organization_stats(db, org.id),
            )
            for org in orgs
        ]

    memberships = list(
        db.scalars(
            select(OrgMembership)
            .where(OrgMembership.user_id == user.id)
            .options(selectinload(OrgMembership.organization))
        ).all()
    )
    items = []
    for membership in memberships:
        org = membership.organization
        if not include_inactive and not org.is_active:
            continue
        items.append(
            serialize_organization(
                org,
                role=membership.role,
                stats=organization_stats(db, org.id),
            )
        )
    items.sort(key=lambda row: row["name"].casefold())
    return items


def create_organization(
    db: Session,
    *,
    name: str,
    slug: str,
    owner: User,
    description: str = "",
) -> Organization:
    name = (name or "").strip()
    if len(name) < 2:
        raise ValueError("Название организации слишком короткое.")
    slug = validate_slug(slug)
    exists = db.scalar(select(Organization).where(Organization.slug == slug))
    if exists:
        raise ValueError(f"Организация со slug «{slug}» уже существует.")
    org = Organization(
        id=new_id(),
        name=name,
        slug=slug,
        description=(description or "").strip(),
        is_active=True,
    )
    db.add(org)
    db.flush()
    db.add(OrgMembership(organization_id=org.id, user_id=owner.id, role="owner"))
    return org


def update_organization(
    db: Session,
    organization_id: str,
    *,
    name: str | None = None,
    slug: str | None = None,
    description: str | None = None,
    is_active: bool | None = None,
) -> Organization:
    org = get_organization(db, organization_id)
    if name is not None:
        name = name.strip()
        if len(name) < 2:
            raise ValueError("Название организации слишком короткое.")
        org.name = name
    if slug is not None:
        slug = validate_slug(slug)
        clash = db.scalar(select(Organization).where(Organization.slug == slug, Organization.id != organization_id))
        if clash:
            raise ValueError(f"Организация со slug «{slug}» уже существует.")
        org.slug = slug
    if description is not None:
        org.description = description.strip()
    if is_active is not None:
        org.is_active = is_active
    org.updated_at = utcnow()
    return org


def deactivate_organization(db: Session, organization_id: str, *, force: bool = False) -> Organization:
    """Soft-disable organization. Refuse if it still has hosts unless force=True."""
    org = get_organization(db, organization_id)
    stats = organization_stats(db, organization_id)
    if stats["host_count"] > 0 and not force:
        raise ValueError(
            f"В организации ещё {stats['host_count']} хост(ов). "
            "Сначала удалите хосты или передайте force=true."
        )
    org.is_active = False
    org.updated_at = utcnow()
    return org


def delete_organization(db: Session, organization_id: str, *, force: bool = False) -> dict:
    """Hard-delete organization (CASCADE hosts/memberships). Prefer deactivate."""
    org = get_organization(db, organization_id)
    stats = organization_stats(db, organization_id)
    if stats["host_count"] > 0 and not force:
        raise ValueError(
            f"Нельзя удалить организацию с хостами ({stats['host_count']}). "
            "Используйте деактивацию или force=true."
        )
    payload = {"id": org.id, "name": org.name, "slug": org.slug, **stats}
    db.delete(org)
    return payload
