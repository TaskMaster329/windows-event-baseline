"""Request dependencies: DB session, auth, organization scope, RBAC."""

from __future__ import annotations

from collections.abc import Callable, Generator
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.database import get_db
from app.models import Organization, OrgMembership, User
from app.services.auth import decode_access_token, ensure_default_organization, serialize_user
from app.services.rbac import has_permission, permissions_for


@dataclass
class AuthContext:
    user: User | None
    organization: Organization
    role: str
    auth_mode: str

    @property
    def organization_id(self) -> str:
        return self.organization.id

    @property
    def is_superadmin(self) -> bool:
        return bool(self.user and self.user.is_superadmin)

    @property
    def permissions(self) -> list[str]:
        if self.auth_mode == "none":
            return permissions_for("owner", is_superadmin=True)
        return permissions_for(self.role, is_superadmin=self.is_superadmin)

    def can(self, permission: str) -> bool:
        if self.auth_mode == "none":
            return True
        return has_permission(self.role, permission, is_superadmin=self.is_superadmin)

    def as_dict(self) -> dict:
        return {
            "auth_mode": self.auth_mode,
            "organization": {
                "id": self.organization.id,
                "name": self.organization.name,
                "slug": self.organization.slug,
            },
            "role": self.role,
            "permissions": self.permissions,
            "user": serialize_user(self.user) if self.user else None,
        }


def db_session() -> Generator[Session, None, None]:
    yield from get_db()


def _bearer_token(request: Request) -> str | None:
    header = request.headers.get("Authorization") or ""
    if header.lower().startswith("bearer "):
        return header[7:].strip() or None
    return None


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = _bearer_token(request)
    if not token:
        return None
    try:
        user_id = decode_access_token(token)
    except Exception:
        return None
    return db.scalar(
        select(User)
        .where(User.id == user_id, User.is_active.is_(True))
        .options(selectinload(User.memberships).selectinload(OrgMembership.organization))
    )


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
    x_org_id: str | None = Header(default=None, alias="X-Org-Id"),
) -> AuthContext:
    settings = get_settings()
    auth_mode = (settings.auth_mode or "local").strip().lower()

    if auth_mode == "none":
        org = None
        if x_org_id:
            org = db.get(Organization, x_org_id)
        if org is None:
            org = ensure_default_organization(db)
            db.commit()
        return AuthContext(user=None, organization=org, role="owner", auth_mode="none")

    token = _bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Требуется вход")
    try:
        user_id = decode_access_token(token)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Сессия недействительна") from exc

    user = db.scalar(
        select(User)
        .where(User.id == user_id, User.is_active.is_(True))
        .options(selectinload(User.memberships).selectinload(OrgMembership.organization))
    )
    if user is None:
        raise HTTPException(status_code=401, detail="Пользователь не найден")

    memberships = list(user.memberships)
    if user.is_superadmin and not memberships:
        org = ensure_default_organization(db)
        db.commit()
        return AuthContext(user=user, organization=org, role="owner", auth_mode=auth_mode)

    if not memberships and not user.is_superadmin:
        raise HTTPException(status_code=403, detail="Нет доступа ни к одной организации")

    selected: OrgMembership | None = None
    if x_org_id:
        selected = next((item for item in memberships if item.organization_id == x_org_id), None)
        if selected is None and user.is_superadmin:
            org = db.get(Organization, x_org_id)
            if org is None:
                raise HTTPException(status_code=404, detail="Организация не найдена")
            return AuthContext(user=user, organization=org, role="owner", auth_mode=auth_mode)
        if selected is None:
            raise HTTPException(status_code=403, detail="Нет доступа к выбранной организации")
    else:
        selected = memberships[0] if memberships else None

    if selected is None:
        org = ensure_default_organization(db)
        db.commit()
        return AuthContext(user=user, organization=org, role="owner", auth_mode=auth_mode)

    return AuthContext(
        user=user,
        organization=selected.organization,
        role=selected.role,
        auth_mode=auth_mode,
    )


def require_org_admin(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if ctx.can("org.members.write") or ctx.can("org.create"):
        return ctx
    raise HTTPException(status_code=403, detail="Недостаточно прав")


def require_permission(permission: str) -> Callable[..., AuthContext]:
    def _dep(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not ctx.can(permission):
            raise HTTPException(status_code=403, detail=f"Нет разрешения: {permission}")
        return ctx

    return _dep
