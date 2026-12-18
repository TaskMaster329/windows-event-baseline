"""Baseline profile CRUD with immutable version snapshots."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.domain import SEVERITIES
from app.models import BaselineProfile, BaselineRequirement, BaselineVersion, EventCatalog, HostProfileAssignment
from app.services.audit import write_audit


def _snapshot(reqs: list[BaselineRequirement]) -> dict:
    return {
        "requirements": [
            {
                "event_id": item.event_id,
                "channel": item.channel,
                "provider": item.provider,
                "name": item.name,
                "severity": item.severity,
                "mandatory": item.mandatory,
                "applicable": item.applicable,
                "mitre_technique_id": item.mitre_technique_id,
                "category": item.category,
            }
            for item in sorted(reqs, key=lambda row: (row.event_id, row.channel, row.provider))
        ]
    }


def bump_version(db: Session, profile: BaselineProfile, changelog: str) -> BaselineVersion:
    profile.current_version += 1
    version = BaselineVersion(
        profile_id=profile.id,
        version_number=profile.current_version,
        changelog=changelog,
        snapshot=_snapshot(list(profile.requirements)),
    )
    db.add(version)
    return version


def create_profile(
    db: Session,
    code: str,
    name: str,
    description: str = "",
    platform: str = "linux",
) -> BaselineProfile:
    from app.platform import normalize_platform

    code = code.strip().lower().replace(" ", "_")
    platform = normalize_platform(platform)
    if db.scalar(select(BaselineProfile).where(BaselineProfile.code == code)):
        raise ValueError("Профиль с таким кодом уже существует.")
    profile = BaselineProfile(
        code=code,
        name=name.strip(),
        description=description or "",
        platform=platform,
        is_builtin=False,
        current_version=1,
    )
    db.add(profile)
    db.flush()
    db.add(
        BaselineVersion(
            profile_id=profile.id,
            version_number=1,
            changelog="Создание профиля",
            snapshot={"requirements": []},
        )
    )
    write_audit(db, "baseline.created", entity_type="baseline_profile", entity_id=profile.id, details={"code": code})
    db.commit()
    db.refresh(profile)
    return profile


def update_profile(db: Session, profile_id: str, name: str | None, description: str | None) -> BaselineProfile:
    profile = db.get(BaselineProfile, profile_id)
    if profile is None:
        raise ValueError("Профиль не найден.")
    if name is not None:
        profile.name = name.strip()
    if description is not None:
        profile.description = description
    write_audit(db, "baseline.updated", entity_type="baseline_profile", entity_id=profile.id)
    db.commit()
    db.refresh(profile)
    return profile


def delete_profile(db: Session, profile_id: str) -> None:
    profile = db.get(BaselineProfile, profile_id)
    if profile is None:
        raise ValueError("Профиль не найден.")
    if profile.is_builtin:
        raise ValueError("Встроенный профиль нельзя удалить.")
    used = db.scalar(
        select(func.count()).select_from(HostProfileAssignment).where(HostProfileAssignment.profile_id == profile_id)
    )
    if used:
        raise ValueError(f"Профиль назначен {used} хостам. Сначала снимите назначения.")
    write_audit(db, "baseline.deleted", entity_type="baseline_profile", entity_id=profile.id, details={"code": profile.code})
    db.delete(profile)
    db.commit()


def add_requirement(db: Session, profile_id: str, data: dict) -> BaselineRequirement:
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.id == profile_id).options(selectinload(BaselineProfile.requirements))
    )
    if profile is None:
        raise ValueError("Профиль не найден.")
    severity = (data.get("severity") or "").lower()
    if severity not in SEVERITIES:
        raise ValueError("Критичность должна быть critical/high/medium/low.")
    catalog_id = data.get("catalog_id")
    if catalog_id:
        catalog = db.get(EventCatalog, catalog_id)
        if catalog is None:
            raise ValueError("Событие каталога не найдено.")
        data = {
            **data,
            "event_id": catalog.event_id,
            "channel": catalog.channel,
            "provider": catalog.provider,
            "name": data.get("name") or catalog.name,
            "description": data.get("description") or catalog.description,
            "category": data.get("category") or catalog.category,
            "subcategory": data.get("subcategory") or catalog.subcategory,
            "audit_recommendation": data.get("audit_recommendation") or catalog.audit_recommendation,
            "doc_url": data.get("doc_url") or catalog.doc_url,
            "source": data.get("source") or catalog.source,
            "mitre_technique_id": data.get("mitre_technique_id") or catalog.mitre_technique_id,
        }
    req = BaselineRequirement(
        profile_id=profile.id,
        catalog_id=catalog_id,
        event_id=int(data["event_id"]),
        channel=data.get("channel") or "",
        provider=data.get("provider") or "",
        name=data["name"],
        description=data.get("description") or "",
        category=data.get("category") or "",
        subcategory=data.get("subcategory") or "",
        severity=severity,
        mandatory=bool(data.get("mandatory", True)),
        applicable=bool(data.get("applicable", True)),
        applicability=data.get("applicability") or f"Профиль {profile.name}",
        inclusion_reason=data.get("inclusion_reason") or "",
        absence_impact=data.get("absence_impact") or "",
        audit_recommendation=data.get("audit_recommendation") or "",
        doc_url=data.get("doc_url") or "",
        source=data.get("source") or "manual",
        source_confidence=data.get("source_confidence") or "manual",
        mitre_technique_id=data.get("mitre_technique_id"),
        is_builtin=False,
    )
    db.add(req)
    db.flush()
    bump_version(db, profile, f"Добавлен Event ID {req.event_id}")
    write_audit(db, "baseline.requirement_added", entity_type="baseline_requirement", entity_id=req.id)
    db.commit()
    db.refresh(req)
    return req


def update_requirement(db: Session, requirement_id: str, data: dict) -> BaselineRequirement:
    req = db.get(BaselineRequirement, requirement_id)
    if req is None:
        raise ValueError("Требование не найдено.")
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.id == req.profile_id).options(selectinload(BaselineProfile.requirements))
    )
    if "severity" in data and data["severity"] is not None:
        severity = str(data["severity"]).lower()
        if severity not in SEVERITIES:
            raise ValueError("Критичность должна быть critical/high/medium/low.")
        req.severity = severity
    for field in (
        "name",
        "description",
        "category",
        "subcategory",
        "applicability",
        "inclusion_reason",
        "absence_impact",
        "audit_recommendation",
        "doc_url",
        "source",
        "mitre_technique_id",
        "channel",
        "provider",
    ):
        if field in data and data[field] is not None:
            setattr(req, field, data[field])
    if "mandatory" in data and data["mandatory"] is not None:
        req.mandatory = bool(data["mandatory"])
    if "applicable" in data and data["applicable"] is not None:
        req.applicable = bool(data["applicable"])
    bump_version(db, profile, f"Изменён Event ID {req.event_id}")
    write_audit(db, "baseline.requirement_updated", entity_type="baseline_requirement", entity_id=req.id)
    db.commit()
    db.refresh(req)
    return req


def delete_requirement(db: Session, requirement_id: str) -> None:
    req = db.get(BaselineRequirement, requirement_id)
    if req is None:
        raise ValueError("Требование не найдено.")
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.id == req.profile_id).options(selectinload(BaselineProfile.requirements))
    )
    event_id = req.event_id
    db.delete(req)
    db.flush()
    bump_version(db, profile, f"Удалён Event ID {event_id}")
    write_audit(db, "baseline.requirement_deleted", entity_type="baseline_requirement", entity_id=requirement_id)
    db.commit()


def export_profile(db: Session, profile_id: str) -> dict:
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.id == profile_id).options(selectinload(BaselineProfile.requirements))
    )
    if profile is None:
        raise ValueError("Профиль не найден.")
    return {
        "code": profile.code,
        "name": profile.name,
        "description": profile.description,
        "version": profile.current_version,
        "requirements": [
            {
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
            }
            for item in profile.requirements
        ],
    }


def import_profile(db: Session, payload: dict, replace: bool = False) -> BaselineProfile:
    code = str(payload.get("code") or "").strip().lower()
    if not code:
        raise ValueError("В импорте нет code.")
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.code == code).options(selectinload(BaselineProfile.requirements))
    )
    if profile is None:
        profile = create_profile(
            db,
            code,
            payload.get("name") or code,
            payload.get("description") or "",
            platform=str(payload.get("platform") or "linux"),
        )
        profile = db.scalar(
            select(BaselineProfile).where(BaselineProfile.id == profile.id).options(selectinload(BaselineProfile.requirements))
        )
    else:
        if payload.get("platform") and profile.platform != payload.get("platform"):
            raise ValueError("Нельзя импортировать профиль другой платформы поверх существующего.")
        profile.name = payload.get("name") or profile.name
        profile.description = payload.get("description") or profile.description
    if replace:
        for item in list(profile.requirements):
            db.delete(item)
        db.flush()
    for item in payload.get("requirements") or []:
        add_requirement(db, profile.id, item)
    profile = db.scalar(
        select(BaselineProfile).where(BaselineProfile.id == profile.id).options(selectinload(BaselineProfile.requirements))
    )
    return profile


def compare_baseline_versions(db: Session, profile_id: str, left: int, right: int) -> dict:
    versions = {
        item.version_number: item
        for item in db.scalars(select(BaselineVersion).where(BaselineVersion.profile_id == profile_id)).all()
    }
    if left not in versions or right not in versions:
        raise ValueError("Указанные версии Baseline не найдены.")
    left_map = {
        f"{item['event_id']}|{item.get('channel')}|{item.get('provider')}": item
        for item in versions[left].snapshot.get("requirements") or []
    }
    right_map = {
        f"{item['event_id']}|{item.get('channel')}|{item.get('provider')}": item
        for item in versions[right].snapshot.get("requirements") or []
    }
    added = [right_map[key] for key in sorted(set(right_map) - set(left_map))]
    removed = [left_map[key] for key in sorted(set(left_map) - set(right_map))]
    modified = []
    for key in sorted(set(left_map) & set(right_map)):
        fields = []
        for field in ("severity", "mandatory", "applicable", "name"):
            if left_map[key].get(field) != right_map[key].get(field):
                fields.append(field)
        if fields:
            modified.append({"key": key, "fields": fields, "before": left_map[key], "after": right_map[key]})
    return {"left": left, "right": right, "added": added, "removed": removed, "modified": modified}
