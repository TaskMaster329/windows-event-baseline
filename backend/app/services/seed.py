"""Load curated catalog and baseline profiles. Idempotent for built-in rows."""

from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    BaselineProfile,
    BaselineRequirement,
    BaselineVersion,
    EventCatalog,
    HostProfileAssignment,
    MitreTechnique,
)
from app.seed_data import EVENTS, MITRE, PROFILES
from app.services.audit import write_audit
from app.services.auth import bootstrap_auth


def _snapshot_requirements(reqs: list[BaselineRequirement]) -> list[dict]:
    return [
        {
            "event_id": item.event_id,
            "channel": item.channel,
            "provider": item.provider,
            "name": item.name,
            "severity": item.severity,
            "mandatory": item.mandatory,
            "applicable": item.applicable,
            "mitre_technique_id": item.mitre_technique_id,
        }
        for item in sorted(reqs, key=lambda row: (row.event_id, row.channel, row.provider))
    ]


def seed_database(db: Session) -> dict:
    seen_mitre: set[str] = set()
    for technique_id, name, tactic, description, notes, url in MITRE:
        if technique_id in seen_mitre:
            continue
        seen_mitre.add(technique_id)
        existing = db.get(MitreTechnique, technique_id)
        if existing is None:
            db.add(
                MitreTechnique(
                    technique_id=technique_id,
                    name=name,
                    tactic=tactic,
                    description=description,
                    detection_notes=notes,
                    url=url,
                )
            )
        else:
            existing.name = name
            existing.tactic = tactic
            existing.description = description
            existing.detection_notes = notes
            existing.url = url

    catalog_map: dict[tuple[int, str, str], EventCatalog] = {}
    for row in db.scalars(select(EventCatalog)).all():
        catalog_map[(row.event_id, row.channel, row.provider)] = row

    created_events = 0
    for item in EVENTS:
        key = (item["event_id"], item["channel"], item["provider"])
        current = catalog_map.get(key)
        if current is None:
            current = EventCatalog(
                event_id=item["event_id"],
                channel=item["channel"],
                provider=item["provider"],
                name=item["name"],
                description=item["description"],
                category=item["category"],
                subcategory=item["subcategory"],
                default_severity=item["severity"],
                audit_recommendation=item["audit_recommendation"],
                doc_url=item["doc_url"],
                source=item["source"],
                source_confidence=item["source_confidence"],
                mitre_technique_id=item.get("mitre"),
                is_builtin=True,
            )
            db.add(current)
            created_events += 1
            catalog_map[key] = current
        elif current.is_builtin:
            current.name = item["name"]
            current.description = item["description"]
            current.category = item["category"]
            current.subcategory = item["subcategory"]
            current.default_severity = item["severity"]
            current.audit_recommendation = item["audit_recommendation"]
            current.doc_url = item["doc_url"]
            current.source = item["source"]
            current.source_confidence = item["source_confidence"]
            current.mitre_technique_id = item.get("mitre")

    db.flush()

    # Убрать встроенные строки каталога, которых больше нет в seed_data.EVENTS.
    wanted_catalog = {(item["event_id"], item["channel"], item["provider"]) for item in EVENTS}
    stale_catalog = [
        row
        for key, row in catalog_map.items()
        if row.is_builtin and key not in wanted_catalog
    ]
    if stale_catalog:
        stale_ids = [row.id for row in stale_catalog]
        db.execute(delete(BaselineRequirement).where(BaselineRequirement.catalog_id.in_(stale_ids)))
        for row in stale_catalog:
            db.delete(row)
            catalog_map.pop((row.event_id, row.channel, row.provider), None)
        db.flush()

    wanted = {code for code, _, _, _platform in PROFILES}
    stale = list(
        db.scalars(
            select(BaselineProfile).where(
                BaselineProfile.is_builtin.is_(True),
                BaselineProfile.code.not_in(wanted),
            )
        ).all()
    )
    if stale:
        stale_ids = [profile.id for profile in stale]
        db.execute(delete(HostProfileAssignment).where(HostProfileAssignment.profile_id.in_(stale_ids)))
        for profile in stale:
            db.delete(profile)
        db.flush()

    profiles: dict[str, BaselineProfile] = {}
    for code, name, description, platform in PROFILES:
        profile = db.scalar(select(BaselineProfile).where(BaselineProfile.code == code))
        if profile is None:
            profile = BaselineProfile(
                code=code,
                name=name,
                description=description,
                platform=platform,
                is_builtin=True,
                current_version=1,
            )
            db.add(profile)
            db.flush()
        else:
            profile.name = name
            profile.description = description
            profile.platform = platform
            profile.is_builtin = True
        profiles[code] = profile

    db.flush()

    # Seed built-in requirements once per profile (do not rewrite custom edits).
    created_requirements = 0
    profiles_needing_seed = {
        code: profile
        for code, profile in profiles.items()
        if db.scalar(
            select(BaselineRequirement.id).where(BaselineRequirement.profile_id == profile.id).limit(1)
        )
        is None
    }
    for item in EVENTS:
        catalog = catalog_map[(item["event_id"], item["channel"], item["provider"])]
        for code in item["profiles"]:
            profile = profiles_needing_seed.get(code)
            if profile is None:
                continue
            db.add(
                BaselineRequirement(
                    profile_id=profile.id,
                    catalog_id=catalog.id,
                    event_id=item["event_id"],
                    channel=item["channel"],
                    provider=item["provider"],
                    name=item["name"],
                    description=item["description"],
                    category=item["category"],
                    subcategory=item["subcategory"],
                    severity=item["severity"],
                    mandatory=bool(item["mandatory"]),
                    applicable=True,
                    applicability=f"Профиль {profile.name}",
                    inclusion_reason=item["inclusion_reason"],
                    absence_impact=item["absence_impact"],
                    audit_recommendation=item["audit_recommendation"],
                    doc_url=item["doc_url"],
                    source=item["source"],
                    source_confidence=item["source_confidence"],
                    mitre_technique_id=item.get("mitre"),
                    is_builtin=True,
                )
            )
            created_requirements += 1

    db.flush()

    for profile in profiles.values():
        if not profile.versions:
            reqs = list(profile.requirements)
            db.add(
                BaselineVersion(
                    profile_id=profile.id,
                    version_number=1,
                    changelog="Первичная загрузка встроенного Baseline.",
                    snapshot={"requirements": _snapshot_requirements(reqs)},
                )
            )
            profile.current_version = 1

    auth_info = bootstrap_auth(db, get_settings())

    write_audit(
        db,
        "seed.completed",
        entity_type="application",
        details={
            "events": created_events,
            "requirements": created_requirements,
            "auth": auth_info,
        },
    )
    db.commit()
    return {
        "profiles": len(profiles),
        "catalog_events": len(catalog_map),
        "created_events": created_events,
        "created_requirements": created_requirements,
        "auth": auth_info,
    }
