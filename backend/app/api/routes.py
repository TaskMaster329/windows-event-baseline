"""REST API for the compliance analyzer."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import AuthContext, get_auth_context, require_permission
from app.config import get_settings
from app.database import get_db
from app.domain import CATALOG_NOTICE, SEVERITIES
from app.platform import get_platform
from app.models import (
    AnalysisDiff,
    AnalysisRun,
    AuditLog,
    BaselineProfile,
    BaselineRequirement,
    EventCatalog,
    Host,
    HostProfileAssignment,
    MitreTechnique,
    Organization,
    OrgMembership,
    UpdateHistory,
    User,
)
from app.schemas import (
    CatalogCreate,
    CatalogUpdate,
    HostUpdate,
    LoginEmail,
    ProfileCreate,
    ProfileUpdate,
    RequirementIn,
)
from app.services.analysis import run_analysis, run_analysis_from_event_ids, serialize_host, serialize_run
from app.services.audit import write_audit
from app.services.auth import (
    add_org_member,
    authenticate_user,
    create_access_token,
    create_organization,
    create_user_with_memberships,
    hash_password,
    manageable_org_ids,
    remove_org_member,
    serialize_user,
    sync_user_memberships,
    update_org_member,
)
from app.services.organizations import (
    deactivate_organization,
    delete_organization,
    get_organization,
    list_organizations_for_user,
    organization_stats,
    serialize_organization,
    update_organization,
)
from app.services.rbac import ALL_PERMISSIONS, permissions_for, roles_catalog
from app.services.baselines import (
    add_requirement,
    compare_baseline_versions,
    create_profile,
    delete_profile,
    delete_requirement,
    export_profile,
    import_profile,
    update_profile,
    update_requirement,
)
from app.services.diffing import compare_snapshots
from app.services.exporting import EXPORTERS, build_report_payload
from app.services.github_updates import GitHubError, check_update
from app.services.matrix import build_org_matrix
from app.services.oac_compliance import (
    evaluate_org,
    evaluate_run,
    get_rule_bindings,
    get_rule_map,
    oac_catalog,
    resolve_oac_role,
    validate_oac_role,
)
from app.services.clickhouse import (
    events_to_csv_bytes,
    fetch_event_counts,
    fetch_rule_catalog,
    fetch_windows_event_counts,
    last_clickhouse_debug,
    public_clickhouse_config,
    save_clickhouse_config,
    test_connection as test_clickhouse_connection,
)
from app.services.siem import (
    fetch_event_ids,
    last_siem_debug,
    public_siem_config,
    save_siem_config,
    validate_days,
    validate_host_ip,
)
from app.services.storage import storage_stats
from app.services.update_plan import validate_tag

router = APIRouter()


class LoginBody(BaseModel):
    email: LoginEmail
    password: str = Field(min_length=1)


class OrgCreateBody(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    slug: str = Field(min_length=2, max_length=64)
    description: str = ""


class OrgUpdateBody(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    slug: str | None = Field(default=None, min_length=2, max_length=64)
    description: str | None = None
    is_active: bool | None = None


class MemberCreateBody(BaseModel):
    email: LoginEmail
    role: str = "analyst"
    password: str | None = None


class MemberUpdateBody(BaseModel):
    role: str | None = None
    is_active: bool | None = None
    password: str | None = None


class MembershipItem(BaseModel):
    organization_id: str
    role: str = "analyst"


class UserMembershipsBody(BaseModel):
    memberships: list[MembershipItem] = Field(default_factory=list)
    is_active: bool | None = None
    password: str | None = None


class UserCreateBody(BaseModel):
    email: LoginEmail
    password: str = Field(min_length=8)
    full_name: str = ""
    memberships: list[MembershipItem] = Field(default_factory=list)
    is_active: bool = True


class SiemSettingsBody(BaseModel):
    base_url: str | None = None
    token: str | None = None
    verify_tls: bool | None = None
    default_days: int | None = Field(default=None, ge=1, le=3650)
    events_path: str | None = None


class SiemQueryBody(BaseModel):
    """Pull SIEM identifiers (legacy). User fields: host_ip (HOST_IP), days (ago Nd)."""

    host_id: str | None = None
    hostname: str | None = None
    host_ip: str | None = None
    days: int = Field(default=1, ge=1, le=3650)
    profile_codes: list[str] | None = None
    os_version: str | None = None
    description: str | None = None
    save_host_ip: bool = True


class ClickHouseSettingsBody(BaseModel):
    base_url: str | None = None
    username: str | None = None
    password: str | None = None
    database: str | None = None
    table: str | None = None
    verify_tls: bool | None = None
    default_days: int | None = Field(default=None, ge=1, le=3650)
    tenant_id: str | None = None
    bulk_source: str | None = None


class ClickHouseQueryBody(BaseModel):
    """Pull SIEM correlation rules from ClickHouse. User fields: host_ip, days."""

    host_id: str | None = None
    hostname: str | None = None
    host_ip: str | None = None
    days: int = Field(default=7, ge=1, le=3650)
    profile_codes: list[str] | None = None
    os_version: str | None = None
    description: str | None = None
    save_host_ip: bool = True


class OacRuleGroupBody(BaseModel):
    id: str
    name: str
    rules: list[str] = []


class OacRuleMapBody(BaseModel):
    groups: list[OacRuleGroupBody] = []
    bindings: dict[str, list[str]] = {}


class OacRuleDiscoverBody(BaseModel):
    host_ip: str
    days: int = Field(default=7, ge=1, le=3650)


def _err(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


def _host_query(organization_id: str, platform: str):
    """Hosts for one Event Analyzer mode only — LEBA and WEBA assets never mix."""
    return select(Host).where(Host.organization_id == organization_id, Host.platform == platform)


def _get_org_host(db: Session, organization_id: str, host_id: str, platform: str, *options) -> Host:
    stmt = _host_query(organization_id, platform).where(Host.id == host_id)
    if options:
        stmt = stmt.options(*options)
    host = db.scalar(stmt)
    if host is None:
        raise HTTPException(404, "Хост не найден")
    return host


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict:
    db.execute(select(1))
    settings = get_settings()
    return {"status": "ok", "version": settings.app_version, "auth_mode": settings.auth_mode}


@router.post("/auth/login")
def auth_login(body: LoginBody, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    if (settings.auth_mode or "local").strip().lower() == "none":
        raise HTTPException(400, "AUTH_MODE=none — вход не требуется")
    user = authenticate_user(db, body.email, body.password)
    if user is None:
        raise HTTPException(401, "Неверный email или пароль")
    token = create_access_token(user.id, settings)
    payload = serialize_user(user)
    orgs = payload["organizations"]
    primary_role = orgs[0]["role"] if orgs else "analyst"

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": payload,
        "organizations": orgs,
        "role": primary_role,
        "permissions": permissions_for(primary_role, is_superadmin=user.is_superadmin),
    }


@router.get("/auth/me")
def auth_me(ctx: AuthContext = Depends(get_auth_context)) -> dict:
    return ctx.as_dict()


@router.get("/orgs")
def list_orgs(
    include_inactive: bool = Query(False),
    ctx: AuthContext = Depends(require_permission("org.read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    return list_organizations_for_user(
        db,
        ctx.user,
        is_superadmin=ctx.is_superadmin,
        include_inactive=include_inactive or ctx.is_superadmin,
    )


@router.post("/orgs")
def create_org(
    body: OrgCreateBody,
    ctx: AuthContext = Depends(require_permission("org.create")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.user is None:
        raise HTTPException(401, "Требуется вход")
    try:
        org = create_organization(db, body.name, body.slug, ctx.user, description=body.description)
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.created", entity_type="organization", entity_id=org.id, details={"slug": org.slug})
    db.commit()
    return serialize_organization(org, role="owner", stats=organization_stats(db, org.id))


@router.get("/orgs/{org_id}")
def get_org(
    org_id: str,
    ctx: AuthContext = Depends(require_permission("org.read")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    try:
        org = get_organization(db, org_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    role = ctx.role if ctx.organization_id == org_id else ("owner" if ctx.is_superadmin else None)
    return serialize_organization(org, role=role, stats=organization_stats(db, org.id))


@router.patch("/orgs/{org_id}")
def patch_org(
    org_id: str,
    body: OrgUpdateBody,
    ctx: AuthContext = Depends(require_permission("org.write")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    try:
        org = update_organization(
            db,
            org_id,
            name=body.name,
            slug=body.slug,
            description=body.description,
            is_active=body.is_active,
        )
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.updated", entity_type="organization", entity_id=org.id)
    db.commit()
    return serialize_organization(org, role=ctx.role, stats=organization_stats(db, org.id))


@router.post("/orgs/{org_id}/deactivate")
def deactivate_org(
    org_id: str,
    force: bool = Query(False),
    ctx: AuthContext = Depends(require_permission("org.write")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    try:
        org = deactivate_organization(db, org_id, force=force)
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.deactivated", entity_type="organization", entity_id=org.id, details={"force": force})
    db.commit()
    return serialize_organization(org, stats=organization_stats(db, org.id))


@router.delete("/orgs/{org_id}")
def remove_org(
    org_id: str,
    force: bool = Query(False),
    ctx: AuthContext = Depends(require_permission("org.write")),
    db: Session = Depends(get_db),
) -> dict:
    if not ctx.is_superadmin and ctx.role != "owner":
        raise HTTPException(403, "Удаление организации доступно owner/superadmin")
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    try:
        payload = delete_organization(db, org_id, force=force)
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.deleted", entity_type="organization", entity_id=org_id, details=payload)
    db.commit()
    return {"ok": True, **payload}


@router.post("/orgs/{org_id}/members")
def create_member(
    org_id: str,
    body: MemberCreateBody,
    ctx: AuthContext = Depends(require_permission("org.members.write")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.organization_id != org_id and not (ctx.user and ctx.user.is_superadmin):
        raise HTTPException(403, "Нет доступа к организации")
    try:
        user = add_org_member(db, org_id, body.email, body.role, body.password)
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.member_added", entity_type="organization", entity_id=org_id, details={"email": body.email})
    db.commit()
    return {"id": user.id, "email": user.email, "role": body.role}


@router.get("/orgs/{org_id}/members")
def list_members(
    org_id: str,
    ctx: AuthContext = Depends(require_permission("org.members.read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    rows = db.scalars(
        select(OrgMembership)
        .where(OrgMembership.organization_id == org_id)
        .options(selectinload(OrgMembership.user))
    ).all()
    return [
        {
            "user_id": item.user_id,
            "email": item.user.email,
            "full_name": item.user.full_name,
            "role": item.role,
            "is_active": item.user.is_active,
            "is_superadmin": item.user.is_superadmin,
        }
        for item in rows
    ]


@router.patch("/orgs/{org_id}/members/{user_id}")
def patch_member(
    org_id: str,
    user_id: str,
    body: MemberUpdateBody,
    ctx: AuthContext = Depends(require_permission("org.members.write")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    try:
        user = update_org_member(
            db,
            org_id,
            user_id,
            role=body.role,
            is_active=body.is_active,
            password=body.password,
        )
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.member_updated", entity_type="user", entity_id=user_id, details={"org": org_id})
    db.commit()
    membership = db.scalar(
        select(OrgMembership).where(OrgMembership.organization_id == org_id, OrgMembership.user_id == user_id)
    )
    return {
        "user_id": user.id,
        "email": user.email,
        "role": membership.role if membership else body.role,
        "is_active": user.is_active,
    }


@router.delete("/orgs/{org_id}/members/{user_id}")
def delete_member(
    org_id: str,
    user_id: str,
    ctx: AuthContext = Depends(require_permission("org.members.write")),
    db: Session = Depends(get_db),
) -> dict:
    if ctx.organization_id != org_id and not ctx.is_superadmin:
        raise HTTPException(403, "Нет доступа к организации")
    try:
        remove_org_member(db, org_id, user_id)
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "org.member_removed", entity_type="user", entity_id=user_id, details={"org": org_id})
    db.commit()
    return {"ok": True}


@router.get("/rbac/roles")
def get_roles_catalog(ctx: AuthContext = Depends(require_permission("roles.read"))) -> dict:
    return {
        "roles": roles_catalog(),
        "permissions": list(ALL_PERMISSIONS),
        "current_role": ctx.role,
        "current_permissions": ctx.permissions,
    }


def _serialize_directory_user(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "is_superadmin": user.is_superadmin,
        "organizations": [
            {
                "id": m.organization_id,
                "name": m.organization.name,
                "slug": m.organization.slug,
                "role": m.role,
                "is_active": m.organization.is_active,
            }
            for m in user.memberships
        ],
    }


@router.get("/admin/users")
def admin_list_users(
    ctx: AuthContext = Depends(require_permission("org.members.read")),
    db: Session = Depends(get_db),
) -> dict:
    """Directory of users + orgs the caller can assign via checkboxes."""
    managed_ids = manageable_org_ids(db, ctx.user, is_superadmin=ctx.is_superadmin)
    orgs = []
    if managed_ids:
        orgs = list(
            db.scalars(
                select(Organization)
                .where(Organization.id.in_(managed_ids))
                .order_by(Organization.name)
            ).all()
        )
    if ctx.is_superadmin or ctx.can("users.manage"):
        users = list(
            db.scalars(select(User).options(selectinload(User.memberships).selectinload(OrgMembership.organization)).order_by(User.email)).all()
        )
    elif managed_ids:
        member_user_ids = db.scalars(
            select(OrgMembership.user_id).where(OrgMembership.organization_id.in_(managed_ids)).distinct()
        ).all()
        users = list(
            db.scalars(
                select(User)
                .where(User.id.in_(list(member_user_ids)))
                .options(selectinload(User.memberships).selectinload(OrgMembership.organization))
                .order_by(User.email)
            ).all()
        ) if member_user_ids else []
    else:
        users = []
    return {
        "organizations": [
            {
                "id": org.id,
                "name": org.name,
                "slug": org.slug,
                "description": org.description or "",
                "is_active": org.is_active,
            }
            for org in orgs
        ],
        "users": [_serialize_directory_user(user) for user in users],
        "manageable_org_ids": managed_ids,
    }


@router.put("/users/{user_id}/memberships")
def put_user_memberships(
    user_id: str,
    body: UserMembershipsBody,
    ctx: AuthContext = Depends(require_permission("org.members.write")),
    db: Session = Depends(get_db),
) -> dict:
    allowed = manageable_org_ids(db, ctx.user, is_superadmin=ctx.is_superadmin)
    try:
        user = sync_user_memberships(
            db,
            user_id,
            [item.model_dump() for item in body.memberships],
            allowed_org_ids=allowed,
        )
        if body.is_active is not None:
            if user.is_superadmin and not body.is_active:
                raise ValueError("Нельзя деактивировать superadmin.")
            user.is_active = body.is_active
        if body.password:
            if len(body.password) < 8:
                raise ValueError("Пароль не короче 8 символов.")
            user.password_hash = hash_password(body.password)
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(
        db,
        "user.memberships_synced",
        entity_type="user",
        entity_id=user_id,
        details={"orgs": [item.organization_id for item in body.memberships]},
    )
    db.commit()
    user = db.scalar(
        select(User)
        .where(User.id == user_id)
        .options(selectinload(User.memberships).selectinload(OrgMembership.organization))
    )
    return _serialize_directory_user(user)


@router.post("/admin/users")
def admin_create_user(
    body: UserCreateBody,
    ctx: AuthContext = Depends(require_permission("org.members.write")),
    db: Session = Depends(get_db),
) -> dict:
    allowed = manageable_org_ids(db, ctx.user, is_superadmin=ctx.is_superadmin)
    try:
        user = create_user_with_memberships(
            db,
            email=body.email,
            password=body.password,
            full_name=body.full_name,
            memberships=[item.model_dump() for item in body.memberships],
            allowed_org_ids=allowed,
        )
        if not body.is_active:
            user.is_active = False
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "user.created", entity_type="user", entity_id=user.id, details={"email": body.email})
    db.commit()
    user = db.scalar(
        select(User)
        .where(User.id == user.id)
        .options(selectinload(User.memberships).selectinload(OrgMembership.organization))
    )
    return _serialize_directory_user(user)


@router.get("/dashboard")
def dashboard(
    ctx: AuthContext = Depends(require_permission("hosts.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    hosts = db.scalars(
        _host_query(ctx.organization_id, platform).options(
            selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
            selectinload(Host.runs),
        )
    ).all()
    host_payloads = [serialize_host(host) for host in hosts]
    analyzed = [item for item in host_payloads if item["last_score"] is not None]
    avg = None
    if analyzed:
        avg = round(sum(item["last_score"] for item in analyzed) / len(analyzed), 2)
    host_ids = [host.id for host in hosts]
    recent = []
    if host_ids:
        recent = db.scalars(
            select(AnalysisRun)
            .where(AnalysisRun.host_id.in_(host_ids))
            .options(selectinload(AnalysisRun.host))
            .order_by(AnalysisRun.analyzed_at.desc())
            .limit(10)
        ).all()
    return {
        "organization": {"id": ctx.organization.id, "name": ctx.organization.name, "slug": ctx.organization.slug},
        "host_count": len(hosts),
        "analyzed_host_count": len(analyzed),
        "average_compliance": avg,
        "critical_missing_total": sum(item["last_critical_missing"] for item in analyzed),
        "high_missing_total": sum(item["last_high_missing"] for item in analyzed),
        "unknown_total": sum(
            (
                sorted(host.runs, key=lambda run: run.version_number)[-1].unknown_count
                if host.runs
                else 0
            )
            for host in hosts
        ),
        "hosts_with_regression": sum(
            1 for item in analyzed if (item.get("score_delta") or 0) < 0 or item["compliance_status"] == "critical_gap"
        ),
        "recent_uploads": [serialize_run(run) for run in recent],
        "hosts": host_payloads,
    }


@router.get("/matrix")
def org_matrix(
    ctx: AuthContext = Depends(require_permission("matrix.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    payload = build_org_matrix(db, ctx.organization_id, platform=platform)
    payload["platform"] = platform
    payload["organization"] = {
        "id": ctx.organization.id,
        "name": ctx.organization.name,
        "slug": ctx.organization.slug,
    }
    return payload


@router.get("/oac/catalog")
def oac_requirements_catalog(
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    platform: str = Depends(get_platform),
) -> dict:
    """Static OAC №130/№98 OS categories — Linux rules or Windows Event IDs by platform."""
    return oac_catalog(platform)


@router.get("/oac/compliance")
def oac_org_compliance(
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    """Org-wide OAC coverage from latest analyses. Read-only overlay — does not touch schemas."""
    payload = evaluate_org(db, ctx.organization_id, platform=platform)
    payload["platform"] = platform
    payload["organization"] = {
        "id": ctx.organization.id,
        "name": ctx.organization.name,
        "slug": ctx.organization.slug,
    }
    return payload


@router.get("/oac/compliance/hosts/{host_id}")
def oac_host_compliance(
    host_id: str,
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    host = _get_org_host(
        db,
        ctx.organization_id,
        host_id,
        platform,
        selectinload(Host.runs).selectinload(AnalysisRun.snapshot),
        selectinload(Host.runs).selectinload(AnalysisRun.host).selectinload(Host.assignments).selectinload(
            HostProfileAssignment.profile
        ),
        selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
    )
    latest = sorted(host.runs, key=lambda run: run.version_number, reverse=True)
    if not latest:
        return {
            "host_id": host.id,
            "hostname": host.hostname,
            "oac_role": resolve_oac_role(host.oac_role, [a.profile.code for a in host.assignments if a.profile]),
            "run_id": None,
            "score": None,
            "status": "no_data",
            "categories": [],
            "sources": oac_catalog(platform)["sources"],
            "platform": platform,
            "message": "Нет загруженных анализов для оценки ОАЦ.",
            "read_only": True,
            "db_safe": True,
        }
    return evaluate_run(latest[0], get_rule_bindings(db) if platform == "linux" else None, platform=platform)


@router.get("/oac/compliance/analyses/{run_id}")
def oac_analysis_compliance(
    run_id: str,
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    run = _get_org_run(
        db,
        ctx.organization_id,
        run_id,
        platform,
        selectinload(AnalysisRun.snapshot),
        selectinload(AnalysisRun.host).selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
    )
    return evaluate_run(run, get_rule_bindings(db) if platform == "linux" else None, platform=platform)


@router.get("/hosts")
def list_hosts(
    q: str | None = None,
    ctx: AuthContext = Depends(require_permission("hosts.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> list[dict]:
    hosts = db.scalars(
        _host_query(ctx.organization_id, platform).options(
            selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
            selectinload(Host.runs),
        )
    ).all()
    items = [serialize_host(host) for host in hosts]
    if q:
        needle = q.casefold()
        items = [
            item
            for item in items
            if needle in item["hostname"].casefold()
            or any(needle in profile["code"].casefold() or needle in profile["name"].casefold() for profile in item["profiles"])
        ]
    return items


@router.get("/hosts/{host_id}")
def get_host(
    host_id: str,
    ctx: AuthContext = Depends(require_permission("hosts.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    host = _get_org_host(
        db,
        ctx.organization_id,
        host_id,
        platform,
        selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
        selectinload(Host.runs).selectinload(AnalysisRun.events),
    )
    payload = serialize_host(host)
    payload["runs"] = [serialize_run(run) for run in sorted(host.runs, key=lambda item: item.version_number, reverse=True)]
    latest = sorted(host.runs, key=lambda item: item.version_number, reverse=True)
    if latest:
        payload["current_issues"] = [
            {
                "event_id": event.event_id,
                "name": event.name,
                "severity": event.severity,
                "status": event.status,
                "channel": event.channel,
            }
            for event in latest[0].events
            if event.status == "missing" and event.mandatory
        ]
    else:
        payload["current_issues"] = []
    return payload


@router.patch("/hosts/{host_id}")
def patch_host(
    host_id: str,
    body: HostUpdate,
    ctx: AuthContext = Depends(require_permission("hosts.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    host = _get_org_host(
        db,
        ctx.organization_id,
        host_id,
        platform,
        selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
        selectinload(Host.runs),
    )
    if body.os_version is not None:
        host.os_version = body.os_version
    if body.description is not None:
        host.description = body.description
    if body.siem_host_ip is not None:
        raw_ip = body.siem_host_ip.strip()
        if raw_ip:
            try:
                host.siem_host_ip = validate_host_ip(raw_ip)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        else:
            host.siem_host_ip = None
    if "oac_role" in body.model_fields_set:
        if not body.oac_role:
            host.oac_role = None
        else:
            try:
                host.oac_role = validate_oac_role(body.oac_role)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
    if body.profile_codes is not None:
        profiles = list(
            db.scalars(
                select(BaselineProfile).where(
                    BaselineProfile.code.in_(body.profile_codes),
                    BaselineProfile.platform == platform,
                )
            ).all()
        )
        if len(profiles) != len(set(body.profile_codes)):
            raise HTTPException(400, "Один или несколько профилей не найдены для текущей платформы")
        host.assignments.clear()
        db.flush()
        for index, profile in enumerate(profiles):
            db.add(HostProfileAssignment(host_id=host.id, profile_id=profile.id, is_primary=index == 0))
    write_audit(db, "host.updated", entity_type="host", entity_id=host.id)
    db.commit()
    return get_host(host_id, ctx, db, platform)


@router.delete("/hosts/{host_id}")
def delete_host(
    host_id: str,
    ctx: AuthContext = Depends(require_permission("hosts.delete")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    host = _get_org_host(db, ctx.organization_id, host_id, platform)
    hostname = host.hostname
    db.delete(host)
    write_audit(db, "host.deleted", entity_type="host", entity_id=host_id, details={"hostname": hostname})
    db.commit()
    return {"ok": True, "hostname": hostname}


@router.post("/upload")
async def upload_csv(
    hostname: str = Form(...),
    profile_codes: str = Form(...),
    files: list[UploadFile] | None = File(None),
    file: UploadFile | None = File(None),
    os_version: str | None = Form(None),
    description: str | None = Form(None),
    ctx: AuthContext = Depends(require_permission("upload.run")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    """Upload one or more CSV period exports for a single host.

    Multiple files are merged (union of identifiers) into one analysis version.
    Accepts ``files`` (multi) and legacy single ``file`` for compatibility.
    """
    settings = get_settings()
    uploads: list[UploadFile] = []
    if files:
        uploads.extend(files)
    if file is not None:
        uploads.append(file)
    # Deduplicate identical UploadFile objects if both fields somehow overlap.
    seen_ids: set[int] = set()
    unique_uploads: list[UploadFile] = []
    for item in uploads:
        marker = id(item)
        if marker in seen_ids:
            continue
        seen_ids.add(marker)
        unique_uploads.append(item)
    if not unique_uploads:
        raise HTTPException(400, "Нужен хотя бы один CSV-файл")

    max_bytes = settings.max_upload_mb * 1024 * 1024
    prepared: list[tuple[str, bytes]] = []
    total = 0
    for item in unique_uploads:
        raw = await item.read()
        name = item.filename or "upload.csv"
        if not raw:
            raise HTTPException(400, f"Файл пуст: {name}")
        total += len(raw)
        if len(raw) > max_bytes:
            raise HTTPException(400, f"Файл {name} больше лимита {settings.max_upload_mb} МБ")
        if total > max_bytes * 4:
            raise HTTPException(400, f"Суммарный размер файлов больше {settings.max_upload_mb * 4} МБ")
        prepared.append((name, raw))

    codes = [item.strip() for item in profile_codes.replace(";", ",").split(",") if item.strip()]
    try:
        run = run_analysis(
            db,
            hostname=hostname,
            profile_codes=codes,
            files=prepared,
            os_version=os_version,
            description=description,
            organization_id=ctx.organization_id,
            platform=platform,
        )
    except ValueError as exc:
        raise _err(exc) from exc
    return serialize_run(run)


@router.get("/settings/siem")
def siem_settings_get(
    ctx: AuthContext = Depends(require_permission("settings.read")),
    db: Session = Depends(get_db),
) -> dict:
    return public_siem_config(db)


@router.put("/settings/siem")
def siem_settings_put(
    body: SiemSettingsBody,
    ctx: AuthContext = Depends(require_permission("settings.write")),
    db: Session = Depends(get_db),
) -> dict:
    try:
        result = save_siem_config(
            db,
            base_url=body.base_url,
            token=body.token,
            verify_tls=body.verify_tls,
            default_days=body.default_days,
            events_path=body.events_path,
        )
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(db, "siem.settings_updated", entity_type="application", details={"configured": result.get("configured")})
    db.commit()
    return result


@router.post("/siem/preview")
def siem_preview(
    body: SiemQueryBody,
    ctx: AuthContext = Depends(require_permission("upload.run")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    """Fetch distinct SIEM identifiers without creating an analysis (legacy)."""
    host = None
    if body.host_id:
        host = _get_org_host(db, ctx.organization_id, body.host_id, platform)
    host_ip = body.host_ip or (host.siem_host_ip if host else None)
    if not host_ip:
        raise HTTPException(400, "Укажите HOST_IP (поле host_ip или siem_host_ip у хоста).")
    try:
        result = fetch_event_ids(db, host_ip=host_ip, days=body.days)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "debug": last_siem_debug()},
        ) from exc
    result["host_id"] = host.id if host else None
    result["hostname"] = host.hostname if host else body.hostname
    return result


@router.post("/siem/analyze")
def siem_analyze(
    body: SiemQueryBody,
    ctx: AuthContext = Depends(require_permission("upload.run")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    """Pull SIEM identifiers and create a new immutable analysis version (legacy)."""
    host = None
    if body.host_id:
        host = _get_org_host(
            db,
            ctx.organization_id,
            body.host_id,
            platform,
            selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
        )
    hostname = (body.hostname or (host.hostname if host else "")).strip()
    if not hostname:
        raise HTTPException(400, "Укажите host_id или hostname.")

    host_ip = body.host_ip or (host.siem_host_ip if host else None)
    if not host_ip:
        raise HTTPException(400, "Укажите HOST_IP (поле host_ip или siem_host_ip у хоста).")

    if body.profile_codes:
        codes = [c.strip() for c in body.profile_codes if c and c.strip()]
    elif host:
        codes = [a.profile.code for a in host.assignments if a.profile]
    else:
        codes = []
    if not codes:
        raise HTTPException(400, "Нужен хотя бы один Baseline-профиль.")

    try:
        ip = validate_host_ip(host_ip)
        days = validate_days(body.days)
        pulled = fetch_event_ids(db, host_ip=ip, days=days)
        if body.save_host_ip and host is not None:
            host.siem_host_ip = ip
            db.flush()
        run = run_analysis_from_event_ids(
            db,
            hostname=hostname,
            profile_codes=codes,
            event_ids=pulled["event_ids"],
            source_label=f"siem-{ip}-ago{days}d.csv",
            os_version=body.os_version or (host.os_version if host else None),
            description=body.description,
            organization_id=ctx.organization_id,
            platform=platform,
        )
        # Persist HOST_IP on newly created hosts too.
        if body.save_host_ip:
            created = db.get(Host, run.host_id)
            if created is not None and created.siem_host_ip != ip:
                created.siem_host_ip = ip
                db.commit()
                db.refresh(run)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "debug": last_siem_debug()},
        ) from exc

    payload = serialize_run(run)
    payload["siem"] = {
        "host_ip": pulled["host_ip"],
        "days": pulled["days"],
        "ago": pulled["ago"],
        "query": pulled["query"],
        "event_count": pulled["count"],
        "debug": pulled.get("debug"),
    }
    return payload


@router.get("/settings/clickhouse")
def clickhouse_settings_get(
    ctx: AuthContext = Depends(require_permission("settings.read")),
    db: Session = Depends(get_db),
) -> dict:
    return public_clickhouse_config(db)


@router.put("/settings/clickhouse")
def clickhouse_settings_put(
    body: ClickHouseSettingsBody,
    ctx: AuthContext = Depends(require_permission("settings.write")),
    db: Session = Depends(get_db),
) -> dict:
    try:
        result = save_clickhouse_config(
            db,
            base_url=body.base_url,
            username=body.username,
            password=body.password,
            database=body.database,
            table=body.table,
            verify_tls=body.verify_tls,
            default_days=body.default_days,
            tenant_id=body.tenant_id,
            bulk_source=body.bulk_source,
        )
    except ValueError as exc:
        raise _err(exc) from exc
    write_audit(
        db,
        "clickhouse.settings_updated",
        entity_type="application",
        details={"configured": result.get("configured"), "database": result.get("database"), "table": result.get("table")},
    )
    db.commit()
    return result


@router.post("/clickhouse/test")
def clickhouse_test(
    ctx: AuthContext = Depends(require_permission("settings.read")),
    db: Session = Depends(get_db),
) -> dict:
    try:
        return test_clickhouse_connection(db)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "debug": last_clickhouse_debug()},
        ) from exc


def _clickhouse_host_ip(body: ClickHouseQueryBody, host: Host | None) -> str:
    host_ip = body.host_ip or (host.siem_host_ip if host else None)
    if not host_ip:
        raise HTTPException(400, "Укажите HOST_IP (поле host_ip или IP хоста в SIEM/ClickHouse).")
    return host_ip


@router.post("/clickhouse/preview")
def clickhouse_preview(
    body: ClickHouseQueryBody,
    ctx: AuthContext = Depends(require_permission("upload.run")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    host = None
    if body.host_id:
        host = _get_org_host(db, ctx.organization_id, body.host_id, platform)
    try:
        fetch = fetch_windows_event_counts if platform == "windows" else fetch_event_counts
        result = fetch(db, host_ip=_clickhouse_host_ip(body, host), days=body.days)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "debug": last_clickhouse_debug()},
        ) from exc
    result["host_id"] = host.id if host else None
    result["hostname"] = host.hostname if host else body.hostname
    result["platform"] = platform
    return result


@router.post("/clickhouse/analyze")
def clickhouse_analyze(
    body: ClickHouseQueryBody,
    ctx: AuthContext = Depends(require_permission("upload.run")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    host = None
    if body.host_id:
        host = _get_org_host(
            db,
            ctx.organization_id,
            body.host_id,
            platform,
            selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
        )
    hostname = (body.hostname or (host.hostname if host else "")).strip()
    if not hostname:
        raise HTTPException(400, "Укажите host_id или hostname.")
    if body.profile_codes:
        codes = [c.strip() for c in body.profile_codes if c and c.strip()]
    elif host:
        codes = [a.profile.code for a in host.assignments if a.profile]
    else:
        codes = []
    if not codes:
        raise HTTPException(400, "Нужен хотя бы один Baseline-профиль.")

    try:
        ip = validate_host_ip(_clickhouse_host_ip(body, host))
        days = validate_days(body.days)
        if platform == "windows":
            pulled = fetch_windows_event_counts(db, host_ip=ip, days=days)
        else:
            pulled = fetch_event_counts(db, host_ip=ip, days=days)
        if body.save_host_ip and host is not None:
            host.siem_host_ip = ip
            db.flush()
        safe_ip = ip.replace(":", "-")
        if platform == "windows":
            run = run_analysis(
                db,
                hostname=hostname,
                profile_codes=codes,
                files=[(f"clickhouse-{safe_ip}-{days}d.csv", events_to_csv_bytes(pulled["events"]))],
                os_version=body.os_version or (host.os_version if host else None),
                description=body.description,
                organization_id=ctx.organization_id,
                platform=platform,
            )
        else:
            run = run_analysis(
                db,
                hostname=hostname,
                profile_codes=codes,
                files=[(f"clickhouse-{safe_ip}-{days}d.csv", b"EventID\n")],
                rules=list(pulled.get("rule_names") or []),
                os_version=body.os_version or (host.os_version if host else None),
                description=body.description,
                organization_id=ctx.organization_id,
                platform=platform,
            )
        if body.save_host_ip:
            created = db.get(Host, run.host_id)
            if created is not None and created.siem_host_ip != ip:
                created.siem_host_ip = ip
                db.commit()
                db.refresh(run)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"message": str(exc), "debug": last_clickhouse_debug()},
        ) from exc

    payload = serialize_run(run)
    payload["clickhouse"] = {
        "host_ip": pulled["host_ip"],
        "days": pulled["days"],
        "query": pulled["query"],
        "event_count": pulled["count"],
        "debug": pulled.get("debug"),
    }
    return payload


@router.get("/analyses")
def list_analyses(
    host_id: str | None = None,
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> list[dict]:
    stmt = (
        select(AnalysisRun)
        .join(Host, Host.id == AnalysisRun.host_id)
        .where(Host.organization_id == ctx.organization_id, Host.platform == platform)
        .options(selectinload(AnalysisRun.host))
        .order_by(AnalysisRun.analyzed_at.desc())
    )
    if host_id:
        stmt = stmt.where(AnalysisRun.host_id == host_id)
    return [serialize_run(run) for run in db.scalars(stmt.limit(200)).all()]


def _get_org_run(db: Session, organization_id: str, run_id: str, platform: str, *options) -> AnalysisRun:
    stmt = (
        select(AnalysisRun)
        .join(Host, Host.id == AnalysisRun.host_id)
        .where(
            AnalysisRun.id == run_id,
            Host.organization_id == organization_id,
            Host.platform == platform,
        )
    )
    if options:
        stmt = stmt.options(*options)
    run = db.scalar(stmt)
    if run is None:
        raise HTTPException(404, "Анализ не найден")
    return run


@router.get("/analyses/{run_id}")
def get_analysis(
    run_id: str,
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    run = _get_org_run(
        db,
        ctx.organization_id,
        run_id,
        platform,
        selectinload(AnalysisRun.host),
        selectinload(AnalysisRun.events),
        selectinload(AnalysisRun.recommendations),
        selectinload(AnalysisRun.snapshot),
    )
    payload = serialize_run(run)
    payload["events"] = [
        {
            "id": event.id,
            "status": event.status,
            "event_id": event.event_id,
            "channel": event.channel,
            "provider": event.provider,
            "name": event.name,
            "severity": event.severity,
            "mandatory": event.mandatory,
            "applicable": event.applicable,
            "category": event.category,
            "subcategory": event.subcategory,
            "description": event.description,
            "inclusion_reason": event.inclusion_reason,
            "absence_impact": event.absence_impact,
            "audit_recommendation": event.audit_recommendation,
            "doc_url": event.doc_url,
            "source": event.source,
            "mitre_technique_id": event.mitre_technique_id,
            "ambiguity": event.ambiguity,
            "ambiguity_note": event.ambiguity_note,
            "profile_codes": event.profile_codes or [],
        }
        for event in run.events
    ]
    payload["recommendations"] = [
        {
            "id": item.id,
            "event_id": item.event_id,
            "category": item.category,
            "text": item.text,
            "basis": item.basis,
            "analysis_event_id": item.analysis_event_id,
        }
        for item in run.recommendations
    ]
    auto_diff = db.scalar(
        select(AnalysisDiff).where(AnalysisDiff.run_id == run.id, AnalysisDiff.is_auto.is_(True)).order_by(AnalysisDiff.created_at.desc())
    )
    payload["diff"] = auto_diff.payload if auto_diff else None
    return payload


@router.get("/analyses/{run_id}/diff")
def get_diff(
    run_id: str,
    base_run_id: str | None = None,
    ctx: AuthContext = Depends(require_permission("analyses.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    run = _get_org_run(db, ctx.organization_id, run_id, platform, selectinload(AnalysisRun.snapshot))
    if run.snapshot is None:
        raise HTTPException(404, "Анализ не найден")
    if base_run_id:
        base = _get_org_run(db, ctx.organization_id, base_run_id, platform, selectinload(AnalysisRun.snapshot))
    else:
        base = db.scalar(
            select(AnalysisRun)
            .where(AnalysisRun.host_id == run.host_id, AnalysisRun.version_number < run.version_number)
            .order_by(AnalysisRun.version_number.desc())
            .options(selectinload(AnalysisRun.snapshot))
        )
    current = {
        "detected": run.snapshot.detected,
        "requirements": run.snapshot.requirements,
        "baseline_versions": run.snapshot.baseline_versions,
    }
    previous = None
    prev_score = None
    if base and base.snapshot:
        previous = {
            "detected": base.snapshot.detected,
            "requirements": base.snapshot.requirements,
            "baseline_versions": base.snapshot.baseline_versions,
        }
        prev_score = base.compliance_score
    return compare_snapshots(previous, current, prev_score, run.compliance_score)


@router.get("/analyses/{run_id}/export/{fmt}")
def export_analysis(
    run_id: str,
    fmt: str,
    ctx: AuthContext = Depends(require_permission("analyses.export")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> Response:
    if fmt not in EXPORTERS:
        raise HTTPException(400, "Формат: json, csv, xlsx, html, pdf")
    detail = get_analysis(run_id, ctx, db, platform)
    payload = build_report_payload(detail, detail["events"], detail["recommendations"], detail.get("diff"))
    media, ext, exporter = EXPORTERS[fmt]
    data = exporter(payload)
    filename = f"{detail.get('hostname') or 'host'}_v{detail['version_number']}.{ext}"
    return Response(
        content=data,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/baselines")
def list_baselines(
    ctx: AuthContext = Depends(require_permission("baselines.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> list[dict]:
    profiles = db.scalars(
        select(BaselineProfile)
        .where(BaselineProfile.platform == platform)
        .options(selectinload(BaselineProfile.requirements))
    ).all()
    result = []
    for profile in profiles:
        host_count = db.scalar(
            select(func.count()).select_from(HostProfileAssignment).where(HostProfileAssignment.profile_id == profile.id)
        )
        result.append(
            {
                "id": profile.id,
                "code": profile.code,
                "name": profile.name,
                "description": profile.description,
                "platform": profile.platform,
                "is_builtin": profile.is_builtin,
                "current_version": profile.current_version,
                "requirement_count": len(profile.requirements),
                "host_count": host_count or 0,
                "created_at": profile.created_at,
                "updated_at": profile.updated_at,
            }
        )
    return result


@router.post("/baselines")
def create_baseline(
    body: ProfileCreate,
    ctx: AuthContext = Depends(require_permission("baselines.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    try:
        profile = create_profile(db, body.code, body.name, body.description, platform=platform)
    except ValueError as exc:
        raise _err(exc) from exc
    return {"id": profile.id, "code": profile.code, "name": profile.name, "platform": profile.platform}


@router.get("/baselines/{profile_id}")
def get_baseline(
    profile_id: str,
    ctx: AuthContext = Depends(require_permission("baselines.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    profile = db.scalar(
        select(BaselineProfile)
        .where(BaselineProfile.id == profile_id, BaselineProfile.platform == platform)
        .options(selectinload(BaselineProfile.requirements), selectinload(BaselineProfile.versions))
    )
    if profile is None:
        raise HTTPException(404, "Профиль не найден")
    return {
        "id": profile.id,
        "code": profile.code,
        "name": profile.name,
        "description": profile.description,
        "platform": profile.platform,
        "is_builtin": profile.is_builtin,
        "current_version": profile.current_version,
        "requirements": [
            {
                "id": item.id,
                "profile_id": item.profile_id,
                "event_id": item.event_id,
                "channel": item.channel,
                "provider": item.provider,
                "name": item.name,
                "description": item.description,
                "category": item.category,
                "subcategory": item.subcategory,
                "severity": item.severity,
                "mandatory": item.mandatory,
                "applicable": item.applicable,
                "applicability": item.applicability,
                "inclusion_reason": item.inclusion_reason,
                "absence_impact": item.absence_impact,
                "audit_recommendation": item.audit_recommendation,
                "doc_url": item.doc_url,
                "source": item.source,
                "mitre_technique_id": item.mitre_technique_id,
                "is_builtin": item.is_builtin,
                "updated_at": item.updated_at,
            }
            for item in profile.requirements
        ],
        "versions": [
            {
                "id": item.id,
                "version_number": item.version_number,
                "changelog": item.changelog,
                "created_at": item.created_at,
            }
            for item in sorted(profile.versions, key=lambda row: row.version_number, reverse=True)
        ],
    }


def _assert_profile_platform(db: Session, profile_id: str, platform: str) -> BaselineProfile:
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.id == profile_id, BaselineProfile.platform == platform)
    )
    if profile is None:
        raise HTTPException(404, "Профиль не найден")
    return profile


@router.patch("/baselines/{profile_id}")
def patch_baseline(
    profile_id: str,
    body: ProfileUpdate,
    ctx: AuthContext = Depends(require_permission("baselines.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    _assert_profile_platform(db, profile_id, platform)
    try:
        update_profile(db, profile_id, body.name, body.description)
    except ValueError as exc:
        raise _err(exc) from exc
    return get_baseline(profile_id, ctx, db, platform)


@router.delete("/baselines/{profile_id}")
def remove_baseline(
    profile_id: str,
    ctx: AuthContext = Depends(require_permission("baselines.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    _assert_profile_platform(db, profile_id, platform)
    try:
        delete_profile(db, profile_id)
    except ValueError as exc:
        raise _err(exc) from exc
    return {"ok": True}


@router.post("/baselines/{profile_id}/requirements")
def create_requirement(
    profile_id: str,
    body: RequirementIn,
    ctx: AuthContext = Depends(require_permission("baselines.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    _assert_profile_platform(db, profile_id, platform)
    try:
        req = add_requirement(db, profile_id, body.model_dump())
    except ValueError as exc:
        raise _err(exc) from exc
    return {"id": req.id, "event_id": req.event_id}


@router.patch("/requirements/{requirement_id}")
def patch_requirement(requirement_id: str, body: dict[str, Any], ctx: AuthContext = Depends(require_permission('baselines.write')), db: Session = Depends(get_db)) -> dict:
    try:
        req = update_requirement(db, requirement_id, body)
    except ValueError as exc:
        raise _err(exc) from exc
    return {"id": req.id, "severity": req.severity, "mandatory": req.mandatory}


@router.delete("/requirements/{requirement_id}")
def remove_requirement(requirement_id: str, ctx: AuthContext = Depends(require_permission('baselines.write')), db: Session = Depends(get_db)) -> dict:
    try:
        delete_requirement(db, requirement_id)
    except ValueError as exc:
        raise _err(exc) from exc
    return {"ok": True}


@router.get("/baselines/{profile_id}/export")
def baseline_export(
    profile_id: str,
    ctx: AuthContext = Depends(require_permission("baselines.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> Response:
    _assert_profile_platform(db, profile_id, platform)
    try:
        payload = export_profile(db, profile_id)
    except ValueError as exc:
        raise _err(exc) from exc
    data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    return Response(content=data, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{payload["code"]}.json"'})


@router.post("/baselines/import")
async def baseline_import(
    file: UploadFile = File(...),
    replace: bool = Form(False),
    ctx: AuthContext = Depends(require_permission("baselines.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    payload = json.loads((await file.read()).decode("utf-8"))
    payload["platform"] = platform
    try:
        profile = import_profile(db, payload, replace=replace)
    except ValueError as exc:
        raise _err(exc) from exc
    return {"id": profile.id, "code": profile.code, "requirement_count": len(profile.requirements), "platform": profile.platform}


@router.get("/baselines/{profile_id}/versions/diff")
def baseline_version_diff(
    profile_id: str,
    left: int = Query(...),
    right: int = Query(...),
    ctx: AuthContext = Depends(require_permission("baselines.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    _assert_profile_platform(db, profile_id, platform)
    try:
        return compare_baseline_versions(db, profile_id, left, right)
    except ValueError as exc:
        raise _err(exc) from exc


@router.get("/events")
def list_events(
    q: str | None = None,
    category: str | None = None,
    mitre: str | None = None,
    ctx: AuthContext = Depends(require_permission("catalog.read")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    # Windows Event ID catalog is WEBA-only; LEBA uses OAC SIEM rules instead.
    if platform != "windows":
        return {
            "notice": "Каталог Event ID относится к режиму WEBA (Windows). Для Linux используйте правила SIEM в Каталоге событий.",
            "items": [],
            "count": 0,
            "platform": platform,
        }
    rows = db.scalars(select(EventCatalog).order_by(EventCatalog.event_id, EventCatalog.channel)).all()
    reqs = db.scalars(
        select(BaselineRequirement)
        .options(selectinload(BaselineRequirement.profile))
        .join(BaselineProfile, BaselineProfile.id == BaselineRequirement.profile_id)
        .where(BaselineProfile.platform == "windows")
    ).all()
    profiles_by_event: dict[str, set[str]] = {}
    for req in reqs:
        key = f"{req.event_id}|{req.channel}|{req.provider}"
        profiles_by_event.setdefault(key, set()).add(req.profile.code)
    items = []
    for row in rows:
        key = f"{row.event_id}|{row.channel}|{row.provider}"
        item = {
            "id": row.id,
            "event_id": row.event_id,
            "channel": row.channel,
            "provider": row.provider,
            "name": row.name,
            "description": row.description,
            "category": row.category,
            "subcategory": row.subcategory,
            "default_severity": row.default_severity,
            "audit_recommendation": row.audit_recommendation,
            "doc_url": row.doc_url,
            "source": row.source,
            "source_confidence": row.source_confidence,
            "mitre_technique_id": row.mitre_technique_id,
            "notes": row.notes,
            "is_builtin": row.is_builtin,
            "baseline_profiles": sorted(profiles_by_event.get(key, set())),
        }
        if category and category.casefold() not in item["category"].casefold():
            continue
        if mitre and (item["mitre_technique_id"] or "").casefold() != mitre.casefold():
            continue
        if q:
            needle = q.casefold()
            blob = f"{item['event_id']} {item['name']} {item['description']} {item['category']} {item['mitre_technique_id'] or ''} {item['channel']}".casefold()
            if needle not in blob:
                continue
        items.append(item)
    return {"notice": CATALOG_NOTICE, "items": items, "count": len(items)}


@router.get("/events/{event_id}")
def get_event(event_id: str, ctx: AuthContext = Depends(require_permission("catalog.read")), db: Session = Depends(get_db)) -> dict:
    row = db.get(EventCatalog, event_id)
    if row is None:
        raise HTTPException(404, "Событие не найдено")
    mitre = db.get(MitreTechnique, row.mitre_technique_id) if row.mitre_technique_id else None
    return {
        "id": row.id,
        "event_id": row.event_id,
        "channel": row.channel,
        "provider": row.provider,
        "name": row.name,
        "description": row.description,
        "category": row.category,
        "subcategory": row.subcategory,
        "default_severity": row.default_severity,
        "audit_recommendation": row.audit_recommendation,
        "doc_url": row.doc_url,
        "source": row.source,
        "source_confidence": row.source_confidence,
        "mitre_technique_id": row.mitre_technique_id,
        "notes": row.notes,
        "is_builtin": row.is_builtin,
        "mitre": None
        if mitre is None
        else {
            "technique_id": mitre.technique_id,
            "name": mitre.name,
            "tactic": mitre.tactic,
            "description": mitre.description,
            "detection_notes": mitre.detection_notes,
            "url": mitre.url,
        },
    }


@router.post("/events")
def create_event(
    body: CatalogCreate,
    ctx: AuthContext = Depends(require_permission("catalog.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    if platform != "windows":
        raise HTTPException(400, "Каталог Event ID редактируется только в режиме WEBA (Windows).")
    if body.default_severity not in SEVERITIES:
        raise HTTPException(400, "Некорректная критичность")
    exists = db.scalar(
        select(EventCatalog).where(
            EventCatalog.event_id == body.event_id,
            EventCatalog.channel == (body.channel or ""),
            EventCatalog.provider == (body.provider or ""),
        )
    )
    if exists:
        raise HTTPException(400, "Такое событие уже есть в каталоге")
    row = EventCatalog(**body.model_dump(), is_builtin=False)
    db.add(row)
    write_audit(db, "catalog.created", entity_type="event_catalog", entity_id=row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "event_id": row.event_id}


@router.patch("/events/{event_id}")
def patch_event(
    event_id: str,
    body: CatalogUpdate,
    ctx: AuthContext = Depends(require_permission("catalog.write")),
    db: Session = Depends(get_db),
    platform: str = Depends(get_platform),
) -> dict:
    if platform != "windows":
        raise HTTPException(400, "Каталог Event ID редактируется только в режиме WEBA (Windows).")
    row = db.get(EventCatalog, event_id)
    if row is None:
        raise HTTPException(404, "Событие не найдено")
    for key, value in body.model_dump(exclude_unset=True).items():
        setattr(row, key, value)
    write_audit(db, "catalog.updated", entity_type="event_catalog", entity_id=row.id)
    db.commit()
    return get_event(event_id, ctx, db)


@router.get("/mitre")
def list_mitre(ctx: AuthContext = Depends(require_permission('catalog.read')), db: Session = Depends(get_db)) -> list[dict]:
    techniques = db.scalars(select(MitreTechnique).order_by(MitreTechnique.technique_id)).all()
    events = db.scalars(select(EventCatalog)).all()
    by_tech: dict[str, list[dict]] = {}
    for event in events:
        if not event.mitre_technique_id:
            continue
        by_tech.setdefault(event.mitre_technique_id, []).append(
            {"event_id": event.event_id, "channel": event.channel, "name": event.name, "id": event.id}
        )
    return [
        {
            "technique_id": item.technique_id,
            "name": item.name,
            "tactic": item.tactic,
            "description": item.description,
            "detection_notes": item.detection_notes,
            "url": item.url,
            "related_events": by_tech.get(item.technique_id, []),
        }
        for item in techniques
    ]


@router.get("/settings/oac-rules")
def oac_rule_map_view(
    ctx: AuthContext = Depends(require_permission("settings.read")),
    db: Session = Depends(get_db),
) -> dict:
    catalog = oac_catalog()
    return {
        "temporary": False,
        "fixed": True,
        "categories": [
            {
                "id": item["id"],
                "clause": item["clause"],
                "title": item["title"],
                "orders": item["orders"],
                "rules": item.get("rules") or [],
            }
            for item in catalog["categories"]
        ],
        **get_rule_map(db),
    }


@router.put("/settings/oac-rules")
def oac_rule_map_save(
    body: OacRuleMapBody,
    ctx: AuthContext = Depends(require_permission("settings.write")),
    db: Session = Depends(get_db),
) -> dict:
    raise HTTPException(400, "Привязки правил зафиксированы в продукте. Смотрите Каталог событий.")


@router.post("/settings/oac-rules/discover")
def oac_rule_discover(
    body: OacRuleDiscoverBody,
    ctx: AuthContext = Depends(require_permission("settings.write")),
    db: Session = Depends(get_db),
) -> dict:
    try:
        found = fetch_rule_catalog(db, host_ip=body.host_ip, days=body.days)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return found


@router.get("/settings")
def settings_view(
    ctx: AuthContext = Depends(require_permission("settings.read")),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    ok = True
    try:
        db.execute(select(1))
    except Exception:
        ok = False
    return {
        "application_name": "Linux Event Baseline Compliance Analyzer",
        "app_version": settings.app_version,
        "github_repo": settings.github_repo,
        "database_ok": ok,
        "storage": storage_stats(),
        "auth_mode": settings.auth_mode,
        "catalog_notice": CATALOG_NOTICE,
        "siem": public_siem_config(db),
        "clickhouse": public_clickhouse_config(db),
        "organization": {
            "id": ctx.organization.id,
            "name": ctx.organization.name,
            "slug": ctx.organization.slug,
        },
        "role": ctx.role,
        "permissions": ctx.permissions,
        "user": serialize_user(ctx.user) if ctx.user else None,
    }


def _update_marker_path():
    from pathlib import Path

    from app.services.storage import data_root

    return Path(data_root()) / "update.requested"


def _update_progress_path():
    from pathlib import Path

    from app.services.storage import data_root

    return Path(data_root()) / "update.progress"


def _read_update_progress() -> dict | None:
    path = _update_progress_path()
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


@router.get("/settings/updates")
def updates_status(ctx: AuthContext = Depends(require_permission('updates.check')), db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    try:
        payload = check_update(settings.github_repo, settings.app_version, settings.github_token)
    except GitHubError as exc:
        payload = {
            "configured": bool(settings.github_repo),
            "current_version": settings.app_version,
            "update_available": False,
            "error": str(exc),
            "message": "Проверка обновлений не удалась.",
        }
    marker = _update_marker_path()
    payload["update_pending"] = marker.exists()
    payload["progress"] = _read_update_progress()
    history = db.scalars(select(UpdateHistory).order_by(UpdateHistory.requested_at.desc()).limit(10)).all()
    payload["history"] = [
        {
            "id": item.id,
            "requested_at": item.requested_at,
            "finished_at": item.finished_at,
            "from_version": item.from_version,
            "to_version": item.to_version,
            "status": item.status,
            "backup_path": item.backup_path,
            "details": item.details,
        }
        for item in history
    ]
    return payload


@router.post("/settings/updates/check")
def updates_check(ctx: AuthContext = Depends(require_permission('updates.check')), db: Session = Depends(get_db)) -> dict:
    write_audit(db, "update.checked", entity_type="application")
    db.commit()
    return updates_status(ctx, db)


def _request_host_update(*, db: Session, hard: bool = False, to_version: str | None = None) -> dict:
    """Write update.requested for systemd apply-update.sh. hard=force reset + no-cache build."""
    from datetime import datetime, timezone

    settings = get_settings()
    if not settings.github_repo:
        raise HTTPException(400, "GITHUB_REPO не задан")
    try:
        info = check_update(settings.github_repo, settings.app_version, settings.github_token)
    except GitHubError as exc:
        raise HTTPException(400, str(exc)) from exc

    if to_version:
        target = validate_tag(to_version)
    else:
        target = validate_tag(info.get("latest_tag") or info.get("latest_version") or "")

    if not hard and not info.get("update_available"):
        raise HTTPException(
            409,
            (info.get("message") or "Обновление не требуется.")
            + " Если прошлый апдейт застрял — используйте Hard update.",
        )

    mode = "hard" if hard else "normal"
    marker = _update_marker_path()
    progress = _update_progress_path()
    marker.parent.mkdir(parents=True, exist_ok=True)
    # Remove first so systemd PathChanged re-fires even if a previous request stuck.
    marker.unlink(missing_ok=True)
    if hard:
        # Drop stuck UI status like «90% · health — Waiting for health check».
        progress.unlink(missing_ok=True)
    body = (
        f"requestedAt={datetime.now(timezone.utc).isoformat()}\n"
        f"fromVersion={settings.app_version}\n"
        f"toVersion={target}\n"
        f"mode={mode}\n"
        f"hard={'1' if hard else '0'}\n"
        f"latestTag={info.get('latest_tag') or ''}\n"
        f"htmlUrl={info.get('html_url') or ''}\n"
    )
    marker.write_text(body, encoding="utf-8")
    progress.write_text(
        json.dumps(
            {
                "percent": 0 if hard else 2,
                "phase": "hard" if hard else "queued",
                "message": (
                    "Hard update: сброшен застрявший прогресс, в очереди systemd (reset/clean/no-cache)…"
                    if hard
                    else "Ожидание host apply (systemd)…"
                ),
                "mode": mode,
                "updatedAt": datetime.now(timezone.utc).isoformat(),
                "done": False,
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    history = UpdateHistory(
        from_version=settings.app_version,
        to_version=target,
        status="requested",
        details={"release": info.get("html_url"), "mode": mode, "hard": hard},
    )
    db.add(history)
    write_audit(
        db,
        "update.requested",
        entity_type="update_history",
        entity_id=history.id,
        details={"to": target, "mode": mode},
    )
    db.commit()
    return {
        "ok": True,
        "history_id": history.id,
        "hard": hard,
        "to_version": target,
        "message": (
            "Hard update запрошен: хост сбросит tracked-файлы, checkout тега и пересоберёт образы без кэша."
            if hard
            else "Обновление запрошено. Хост применит его через systemd (weba-update.path)."
        ),
        "marker": str(marker),
    }


@router.post("/settings/updates/apply")
def updates_apply(ctx: AuthContext = Depends(require_permission('updates.apply')), db: Session = Depends(get_db)) -> dict:
    """Request a host-side update (systemd path unit → scripts/apply-update.sh).

    The API never talks to the Docker socket. It only writes data/update.requested.
    """
    return _request_host_update(db=db, hard=False)


@router.post("/settings/updates/apply-hard")
def updates_apply_hard(
    to_version: str | None = Query(None, description="Optional tag, e.g. 1.1.6 or v1.1.6"),
    ctx: AuthContext = Depends(require_permission("updates.apply")),
    db: Session = Depends(get_db),
) -> dict:
    """Force host update even if versions match or a previous apply failed.

    Host script uses git reset --hard / clean and docker compose build --no-cache.
    Runtime state (data/, backups/, deploy/.env, configs/backend.env) is preserved.
    """
    return _request_host_update(db=db, hard=True, to_version=to_version)


@router.get("/audit")
def audit_log(ctx: AuthContext = Depends(require_permission('audit.read')), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(100)).all()
    return [
        {
            "id": row.id,
            "created_at": row.created_at,
            "action": row.action,
            "entity_type": row.entity_type,
            "entity_id": row.entity_id,
            "details": row.details,
        }
        for row in rows
    ]
