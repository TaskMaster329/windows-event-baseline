"""Baseline matching and weighted compliance score.

Statuses:
- present: Event ID from the CSV matches a baseline requirement.
- missing: applicable baseline requirement was not seen.
- unknown: Event ID is not in the catalog.
- out_of_baseline: catalog knows the event, but it is not in the host baseline.
- not_applicable: requirement is marked not applicable and is excluded from the score.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from app.domain import SEVERITY_WEIGHT, requirement_key


@dataclass
class CatalogEntry:
    event_id: int
    channel: str
    provider: str
    name: str
    description: str = ""
    category: str = ""
    subcategory: str = ""
    severity: str = "medium"
    doc_url: str = ""
    source: str = ""
    mitre_technique_id: str | None = None
    catalog_id: str | None = None
    audit_recommendation: str = ""


@dataclass
class Requirement:
    event_id: int
    channel: str
    provider: str
    name: str
    severity: str
    mandatory: bool
    applicable: bool
    description: str = ""
    category: str = ""
    subcategory: str = ""
    inclusion_reason: str = ""
    absence_impact: str = ""
    audit_recommendation: str = ""
    doc_url: str = ""
    source: str = ""
    mitre_technique_id: str | None = None
    profiles: list[str] = field(default_factory=list)
    applicability: str = ""
    catalog_id: str | None = None

    @property
    def key(self) -> str:
        return requirement_key(self.event_id, self.channel, self.provider)


@dataclass
class Detected:
    event_id: int
    channel: str | None = None
    provider: str | None = None


@dataclass
class Finding:
    status: str
    event_id: int
    channel: str = ""
    provider: str = ""
    name: str = ""
    severity: str = ""
    mandatory: bool = False
    applicable: bool = True
    category: str = ""
    subcategory: str = ""
    description: str = ""
    inclusion_reason: str = ""
    absence_impact: str = ""
    audit_recommendation: str = ""
    doc_url: str = ""
    source: str = ""
    mitre_technique_id: str | None = None
    ambiguity: bool = False
    ambiguity_note: str = ""
    profile_codes: list[str] = field(default_factory=list)
    catalog_id: str | None = None
    requirement_key: str = ""


@dataclass
class Score:
    percent: float | None
    weight_present: int
    weight_total: int


@dataclass
class Analysis:
    findings: list[Finding]
    score: Score
    present_count: int
    missing_count: int
    missing_optional_count: int
    unknown_count: int
    out_of_baseline_count: int
    not_applicable_count: int
    critical_missing: int
    high_missing: int
    medium_missing: int
    low_missing: int
    ambiguous_count: int
    fingerprint: str


def merge_requirements(items: list[Requirement]) -> list[Requirement]:
    """Union of profiles. The same Event ID + channel + provider is kept once."""
    merged: dict[str, Requirement] = {}
    rank = SEVERITY_WEIGHT
    for item in items:
        current = merged.get(item.key)
        if current is None:
            merged[item.key] = Requirement(**{**item.__dict__, "profiles": list(item.profiles)})
            continue
        current.profiles = sorted(set(current.profiles) | set(item.profiles))
        if item.mandatory:
            current.mandatory = True
        if item.applicable is False and current.applicable is False:
            current.applicable = False
        else:
            # Applicable in any assigned profile keeps the requirement in scope.
            current.applicable = current.applicable or item.applicable
        if rank[item.severity] > rank[current.severity]:
            current.severity = item.severity
        if len(item.description or "") > len(current.description or ""):
            current.description = item.description
            current.inclusion_reason = item.inclusion_reason or current.inclusion_reason
            current.absence_impact = item.absence_impact or current.absence_impact
            current.audit_recommendation = item.audit_recommendation or current.audit_recommendation
    return list(merged.values())


def compliance_score(requirements: list[Requirement], present_keys: set[str]) -> Score:
    applicable = [item for item in requirements if item.mandatory and item.applicable]
    if not applicable:
        return Score(percent=None, weight_present=0, weight_total=0)
    total = sum(SEVERITY_WEIGHT[item.severity] for item in applicable)
    present = sum(SEVERITY_WEIGHT[item.severity] for item in applicable if item.key in present_keys)
    if total == 0:
        return Score(percent=None, weight_present=0, weight_total=0)
    return Score(percent=round(present * 100 / total, 2), weight_present=present, weight_total=total)


def _catalog_index(catalog: list[CatalogEntry]) -> dict[int, list[CatalogEntry]]:
    index: dict[int, list[CatalogEntry]] = {}
    for entry in catalog:
        index.setdefault(entry.event_id, []).append(entry)
    return index


def _matches_detected(requirement: Requirement, detected: Detected) -> bool:
    if detected.event_id != requirement.event_id:
        return False
    if detected.channel and requirement.channel and detected.channel.lower() != requirement.channel.lower():
        return False
    if detected.provider and requirement.provider and detected.provider.lower() != requirement.provider.lower():
        return False
    return True


def _ambiguous(detected: Detected, catalog_for_id: list[CatalogEntry]) -> str:
    if detected.channel:
        return ""
    channels = sorted({entry.channel for entry in catalog_for_id if entry.channel})
    if len(channels) > 1:
        return (
            f"Event ID {detected.event_id} есть в нескольких каналах ({', '.join(channels)}). "
            "В CSV канал не указан, поэтому сопоставление неоднозначно и канал не выбирался автоматически."
        )
    return ""


def analyze(detected: list[Detected], requirements: list[Requirement], catalog: list[CatalogEntry]) -> Analysis:
    requirements = merge_requirements(requirements)
    by_id = _catalog_index(catalog)
    present_keys: set[str] = set()
    findings: list[Finding] = []
    ambiguous_count = 0

    for requirement in requirements:
        matched = [row for row in detected if _matches_detected(requirement, row)]
        note = ""
        ambiguous = False
        if matched:
            notes = [text for text in (_ambiguous(row, by_id.get(row.event_id, [])) for row in matched) if text]
            if notes:
                ambiguous = True
                note = notes[0]
                ambiguous_count += 1
        if not requirement.applicable:
            status = "not_applicable"
        elif matched:
            status = "present"
            present_keys.add(requirement.key)
        else:
            status = "missing"
        findings.append(
            Finding(
                status=status,
                event_id=requirement.event_id,
                channel=requirement.channel,
                provider=requirement.provider,
                name=requirement.name,
                severity=requirement.severity,
                mandatory=requirement.mandatory,
                applicable=requirement.applicable,
                category=requirement.category,
                subcategory=requirement.subcategory,
                description=requirement.description,
                inclusion_reason=requirement.inclusion_reason,
                absence_impact=requirement.absence_impact,
                audit_recommendation=requirement.audit_recommendation,
                doc_url=requirement.doc_url,
                source=requirement.source,
                mitre_technique_id=requirement.mitre_technique_id,
                ambiguity=ambiguous,
                ambiguity_note=note,
                profile_codes=list(requirement.profiles),
                catalog_id=requirement.catalog_id,
                requirement_key=requirement.key,
            )
        )

    matched_any = {requirement.key for requirement in requirements if any(_matches_detected(requirement, row) for row in detected)}
    seen_out: set[str] = set()
    unknown_ids: set[int] = set()
    for row in detected:
        all_entries = by_id.get(row.event_id, [])
        if row.channel:
            entries = [entry for entry in all_entries if entry.channel.lower() == row.channel.lower()]
        else:
            entries = all_entries
        related = [requirement for requirement in requirements if _matches_detected(requirement, row)]
        if related:
            continue
        if not entries and row.event_id not in unknown_ids:
            unknown_ids.add(row.event_id)
            findings.append(
                Finding(
                    status="unknown",
                    event_id=row.event_id,
                    channel=row.channel or "",
                    provider=row.provider or "",
                    name="Неизвестное событие",
                    description=(
                        "Пара Event ID и канала отсутствует в каталоге. Тот же Event ID известен в других каналах, "
                        "но канал из CSV не подменялся."
                        if all_entries and row.channel
                        else "Идентификатора нет в каталоге приложения. Канал не определялся, если его не было в CSV."
                    ),
                    requirement_key=requirement_key(row.event_id, row.channel, row.provider),
                )
            )
            continue
        if not entries:
            continue
        note = _ambiguous(row, by_id.get(row.event_id, []))
        for entry in entries:
            if row.channel and entry.channel and entry.channel.lower() != row.channel.lower():
                continue
            key = requirement_key(entry.event_id, entry.channel, entry.provider)
            if key in matched_any or key in seen_out:
                continue
            seen_out.add(key)
            findings.append(
                Finding(
                    status="out_of_baseline",
                    event_id=entry.event_id,
                    channel=entry.channel,
                    provider=entry.provider,
                    name=entry.name,
                    severity=entry.severity,
                    category=entry.category,
                    subcategory=entry.subcategory,
                    description=entry.description,
                    doc_url=entry.doc_url,
                    source=entry.source,
                    mitre_technique_id=entry.mitre_technique_id,
                    audit_recommendation=entry.audit_recommendation,
                    ambiguity=bool(note),
                    ambiguity_note=note,
                    catalog_id=entry.catalog_id,
                    requirement_key=key,
                )
            )

    score = compliance_score(requirements, present_keys)

    def count(status: str, **extra) -> int:
        return sum(1 for item in findings if item.status == status and all(getattr(item, k) == v for k, v in extra.items()))

    missing_mandatory = [
        item for item in findings if item.status == "missing" and item.mandatory and item.applicable
    ]
    by_sev = {level: 0 for level in SEVERITY_WEIGHT}
    for item in missing_mandatory:
        by_sev[item.severity] = by_sev.get(item.severity, 0) + 1
    payload = [
        {
            "key": item.key,
            "severity": item.severity,
            "mandatory": item.mandatory,
            "applicable": item.applicable,
            "event_id": item.event_id,
        }
        for item in sorted(requirements, key=lambda row: row.key)
    ]
    fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    return Analysis(
        findings=findings,
        score=score,
        present_count=count("present"),
        missing_count=len(missing_mandatory),
        missing_optional_count=count("missing", mandatory=False),
        unknown_count=count("unknown"),
        out_of_baseline_count=count("out_of_baseline"),
        not_applicable_count=count("not_applicable"),
        critical_missing=by_sev["critical"],
        high_missing=by_sev["high"],
        medium_missing=by_sev["medium"],
        low_missing=by_sev["low"],
        ambiguous_count=ambiguous_count,
        fingerprint=fingerprint,
    )
