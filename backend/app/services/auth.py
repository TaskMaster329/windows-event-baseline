"""Password hashing, JWT, and bootstrap admin/org."""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import Settings, get_settings
from app.models import Organization, OrgMembership, User, new_id
from app.services.storage import data_root

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
logger = logging.getLogger(__name__)

# Never ship this as a live default in UI; kept only to detect legacy env leftovers.
_INSECURE_BOOTSTRAP_PASSWORDS = frozenset({"", "changemenow!", "changeme", "admin", "password", "password123"})


def _write_initial_credentials(email: str, password: str) -> str:
    path = data_root() / "initial_admin_credentials.txt"
    body = (
        "# WEBA initial administrator credentials — delete this file after first login.\n"
        f"email={email}\n"
        f"password={password}\n"
    )
    path.write_text(body, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return str(path)


def resolve_bootstrap_password(settings: Settings) -> tuple[str, bool]:
    """Return (password, generated). Empty/weak env value → generate a random one."""
    raw = (settings.bootstrap_admin_password or "").strip()
    if raw and raw.casefold() not in _INSECURE_BOOTSTRAP_PASSWORDS:
        return raw, False
    return secrets.token_urlsafe(18), True


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_access_token(user_id: str, settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    payload = {
        "sub": user_id,
        "exp": datetime.now(timezone.utc) + timedelta(hours=settings.jwt_expire_hours),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str, settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    user_id = payload.get("sub")
    if not user_id:
        raise jwt.InvalidTokenError("missing subject")
    return str(user_id)


def ensure_default_organization(db: Session, settings: Settings | None = None) -> Organization:
    settings = settings or get_settings()
    org = db.scalar(select(Organization).where(Organization.slug == settings.bootstrap_org_slug))
    if org is None:
        org = Organization(name=settings.bootstrap_org_name, slug=settings.bootstrap_org_slug)
        db.add(org)
        db.flush()
    return org


def bootstrap_auth(db: Session, settings: Settings | None = None) -> dict:
    """Create default org + admin if missing. Idempotent.

    If BOOTSTRAP_ADMIN_PASSWORD is empty or a known weak default, a random
    password is generated and written once to data/initial_admin_credentials.txt.
    """
    settings = settings or get_settings()
    org = ensure_default_organization(db, settings)

    email = (settings.bootstrap_admin_email or "").strip().lower() or "admin@weba.local"
    user = db.scalar(select(User).where(User.email == email))
    created_user = False
    credentials_file = None
    generated_password = False
    if user is None:
        password, generated_password = resolve_bootstrap_password(settings)
        user = User(
            email=email,
            full_name="Administrator",
            password_hash=hash_password(password),
            is_active=True,
            is_superadmin=True,
        )
        db.add(user)
        db.flush()
        created_user = True
        credentials_file = _write_initial_credentials(email, password)
        logger.warning(
            "Bootstrap admin created (%s). Initial credentials written to %s — change password and delete the file.",
            email,
            credentials_file,
        )

    membership_created = False
    if user is not None:
        membership = db.scalar(
            select(OrgMembership).where(
                OrgMembership.organization_id == org.id,
                OrgMembership.user_id == user.id,
            )
        )
        if membership is None:
            db.add(OrgMembership(organization_id=org.id, user_id=user.id, role="owner"))
            membership_created = True

    return {
        "organization_id": org.id,
        "user_id": user.id if user else None,
        "created_user": created_user,
        "membership_created": membership_created,
        "generated_password": generated_password,
        "credentials_file": credentials_file,
    }


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    user = db.scalar(
        select(User)
        .where(User.email == email.strip().lower())
        .options(selectinload(User.memberships).selectinload(OrgMembership.organization))
    )
    if user is None or not user.is_active:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def serialize_user(user: User) -> dict:
    orgs = []
    for membership in user.memberships:
        orgs.append(
            {
                "id": membership.organization.id,
                "name": membership.organization.name,
                "slug": membership.organization.slug,
                "role": membership.role,
            }
        )
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "is_superadmin": user.is_superadmin,
        "organizations": orgs,
    }


def create_organization(db: Session, name: str, slug: str, owner: User) -> Organization:
    slug = slug.strip().lower().replace(" ", "-")
    if not slug or not name.strip():
        raise ValueError("Название и slug организации обязательны.")
    exists = db.scalar(select(Organization).where(Organization.slug == slug))
    if exists:
        raise ValueError(f"Организация со slug «{slug}» уже существует.")
    org = Organization(id=new_id(), name=name.strip(), slug=slug)
    db.add(org)
    db.flush()
    db.add(OrgMembership(organization_id=org.id, user_id=owner.id, role="owner"))
    return org


def add_org_member(db: Session, organization_id: str, email: str, role: str, password: str | None = None) -> User:
    email = email.strip().lower()
    if role not in {"owner", "admin", "analyst"}:
        raise ValueError("Роль должна быть owner, admin или analyst.")
    org = db.get(Organization, organization_id)
    if org is None:
        raise ValueError("Организация не найдена.")
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        if not password:
            raise ValueError("Для нового пользователя нужен пароль.")
        if len(password) < 8:
            raise ValueError("Пароль не короче 8 символов.")
        user = User(
            email=email,
            full_name=email.split("@")[0],
            password_hash=hash_password(password),
            is_active=True,
            is_superadmin=False,
        )
        db.add(user)
        db.flush()
    membership = db.scalar(
        select(OrgMembership).where(
            OrgMembership.organization_id == organization_id,
            OrgMembership.user_id == user.id,
        )
    )
    if membership is None:
        db.add(OrgMembership(organization_id=organization_id, user_id=user.id, role=role))
    else:
        membership.role = role
    return user


def update_org_member(
    db: Session,
    organization_id: str,
    user_id: str,
    *,
    role: str | None = None,
    is_active: bool | None = None,
    password: str | None = None,
) -> User:
    membership = db.scalar(
        select(OrgMembership)
        .where(OrgMembership.organization_id == organization_id, OrgMembership.user_id == user_id)
        .options(selectinload(OrgMembership.user))
    )
    if membership is None:
        raise ValueError("Участник не найден в организации.")
    user = membership.user
    if role is not None:
        if role not in {"owner", "admin", "analyst"}:
            raise ValueError("Роль должна быть owner, admin или analyst.")
        membership.role = role
    if is_active is not None:
        if user.is_superadmin and not is_active:
            raise ValueError("Нельзя деактивировать superadmin.")
        user.is_active = is_active
    if password:
        if len(password) < 8:
            raise ValueError("Пароль не короче 8 символов.")
        user.password_hash = hash_password(password)
    return user


def remove_org_member(db: Session, organization_id: str, user_id: str) -> None:
    membership = db.scalar(
        select(OrgMembership)
        .where(OrgMembership.organization_id == organization_id, OrgMembership.user_id == user_id)
        .options(selectinload(OrgMembership.user))
    )
    if membership is None:
        raise ValueError("Участник не найден в организации.")
    if membership.user.is_superadmin and membership.role == "owner":
        owners = db.scalars(
            select(OrgMembership).where(
                OrgMembership.organization_id == organization_id,
                OrgMembership.role == "owner",
            )
        ).all()
        if len(list(owners)) <= 1:
            raise ValueError("Нельзя удалить последнего owner.")
    db.delete(membership)
