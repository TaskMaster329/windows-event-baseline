"""CSV upload → parse → baseline match → immutable run + auto-diff."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.domain import ABSENCE_DISCLAIMER, compliance_status, requirement_key
from app.models import (
    AnalysisDiff,
    AnalysisEvent,
    AnalysisRun,
    AnalysisSnapshot,
    BaselineProfile,
    BaselineRequirement,
    EventCatalog,
    Host,
    HostProfileAssignment,
    Recommendation,
)
from app.services.audit import write_audit
from app.services.diffing import compare_snapshots
from app.services.engine import CatalogEntry, Detected, Requirement, analyze
from app.services.parser import merge_parse_results, parse_csv
from app.services.recommendations import recommend
from app.services.storage import save_upload

MAX_FILES_PER_UPLOAD = 52


def normalize_hostname(hostname: str) -> str:
    return (hostname or "").strip().casefold()


def get_or_create_host(
    db: Session,
    hostname: str,
    profile_codes: list[str],
    os_version: str | None = None,
    description: str | None = None,
    organization_id: str | None = None,
    platform: str = "linux",
) -> Host:
    from app.platform import normalize_platform

    hostname = hostname.strip()
    if not hostname:
        raise ValueError("Hostname обязателен.")
    if not profile_codes:
        raise ValueError("Нужен хотя бы один Baseline-профиль.")
    if not organization_id:
        raise ValueError("organization_id обязателен.")
    platform = normalize_platform(platform)
    normalized = normalize_hostname(hostname)
    host = db.scalar(
        select(Host).where(
            Host.organization_id == organization_id,
            Host.hostname_normalized == normalized,
            Host.platform == platform,
        )
    )
    profiles = list(
        db.scalars(
            select(BaselineProfile).where(
                BaselineProfile.code.in_(profile_codes),
                BaselineProfile.platform == platform,
            )
        ).all()
    )
    found = {item.code for item in profiles}
    missing = [code for code in profile_codes if code not in found]
    if missing:
        raise ValueError(f"Неизвестные профили для {platform}: {', '.join(missing)}")

    if host is None:
        host = Host(
            organization_id=organization_id,
            hostname=hostname,
            hostname_normalized=normalized,
            platform=platform,
            os_version=os_version,
            description=description,
        )
        db.add(host)
        db.flush()
        for index, profile in enumerate(profiles):
            db.add(HostProfileAssignment(host_id=host.id, profile_id=profile.id, is_primary=index == 0))
    else:
        if os_version is not None:
            host.os_version = os_version or host.os_version
        if description is not None:
            host.description = description
        # Keep existing assignments unless upload explicitly replaces them via profile_codes.
        existing = {assignment.profile.code for assignment in host.assignments}
        if set(profile_codes) != existing:
            host.assignments.clear()
            db.flush()
            for index, profile in enumerate(profiles):
                db.add(HostProfileAssignment(host_id=host.id, profile_id=profile.id, is_primary=index == 0))
    db.flush()
    return host


def _load_requirements(db: Session, profile_codes: list[str]) -> tuple[list[Requirement], dict[str, int]]:
    profiles = list(
        db.scalars(
            select(BaselineProfile)
            .where(BaselineProfile.code.in_(profile_codes))
            .options(selectinload(BaselineProfile.requirements))
        ).all()
    )
    versions = {profile.code: profile.current_version for profile in profiles}
    requirements: list[Requirement] = []
    for profile in profiles:
        for item in profile.requirements:
            requirements.append(
                Requirement(
                    event_id=item.event_id,
                    channel=item.channel,
                    provider=item.provider,
                    name=item.name,
                    severity=item.severity,
                    mandatory=item.mandatory,
                    applicable=item.applicable,
                    description=item.description,
                    category=item.category,
                    subcategory=item.subcategory,
                    inclusion_reason=item.inclusion_reason,
                    absence_impact=item.absence_impact,
                    audit_recommendation=item.audit_recommendation,
                    doc_url=item.doc_url,
                    source=item.source,
                    mitre_technique_id=item.mitre_technique_id,
                    profiles=[profile.code],
                    applicability=item.applicability,
                    catalog_id=item.catalog_id,
                )
            )
    return requirements, versions


def _load_catalog(db: Session) -> list[CatalogEntry]:
    rows = db.scalars(select(EventCatalog)).all()
    return [
        CatalogEntry(
            event_id=row.event_id,
            channel=row.channel,
            provider=row.provider,
            name=row.name,
            description=row.description,
            category=row.category,
            subcategory=row.subcategory,
            severity=row.default_severity,
            doc_url=row.doc_url,
            source=row.source,
            mitre_technique_id=row.mitre_technique_id,
            catalog_id=row.id,
            audit_recommendation=row.audit_recommendation,
        )
        for row in rows
    ]


def _requirement_snapshot(requirements: list[Requirement]) -> list[dict]:
    return [
        {
            "key": item.key,
            "event_id": item.event_id,
            "channel": item.channel,
            "provider": item.provider,
            "name": item.name,
            "severity": item.severity,
            "mandatory": item.mandatory,
            "applicable": item.applicable,
            "profiles": item.profiles,
        }
        for item in sorted(requirements, key=lambda row: row.key)
    ]


def run_analysis_from_event_ids(
    db: Session,
    *,
    hostname: str,
    profile_codes: list[str],
    event_ids: list[int],
    source_label: str = "siem-events.csv",
    os_version: str | None = None,
    description: str | None = None,
    organization_id: str | None = None,
    platform: str = "windows",
) -> AnalysisRun:
    """Create an analysis version from a list of Event IDs (e.g. SIEM query result)."""
    from app.services.siem import event_ids_to_csv_bytes

    unique = sorted({int(eid) for eid in event_ids})
    if not unique:
        raise ValueError("SIEM не вернул ни одного идентификатора события.")
    csv_bytes = event_ids_to_csv_bytes(unique)
    return run_analysis(
        db,
        hostname=hostname,
        profile_codes=profile_codes,
        files=[(source_label, csv_bytes)],
        os_version=os_version,
        description=description,
        organization_id=organization_id,
        platform=platform,
    )


def run_analysis(
    db: Session,
    *,
    hostname: str,
    profile_codes: list[str],
    files: list[tuple[str, bytes]] | None = None,
    csv_bytes: bytes | None = None,
    original_filename: str | None = None,
    os_version: str | None = None,
    description: str | None = None,
    organization_id: str | None = None,
    rules: list[str] | None = None,
    platform: str = "linux",
) -> AnalysisRun:
    """Run one analysis for a host.

    ``files`` is a list of (filename, content) CSV exports for the same host —
    typically weekly slices that together cover a longer window. Identifiers are
    unioned before baseline matching; one immutable analysis version is created.
    """
    upload_files = list(files or [])
    if not upload_files and csv_bytes is not None:
        upload_files = [(original_filename or "upload.csv", csv_bytes)]
    if not upload_files:
        raise ValueError("Нужен хотя бы один CSV-файл.")
    if len(upload_files) > MAX_FILES_PER_UPLOAD:
        raise ValueError(f"Слишком много файлов: максимум {MAX_FILES_PER_UPLOAD} за одну загрузку.")

    parsed_parts = []
    for name, raw in upload_files:
        filename = (name or "upload.csv").strip() or "upload.csv"
        if not filename.lower().endswith(".csv"):
            raise ValueError(f"Поддерживается только CSV: {filename}")
        if not raw:
            raise ValueError(f"Файл пуст: {filename}")
        parsed_parts.append((filename, parse_csv(raw)))

    parsed = merge_parse_results(parsed_parts)
    host = get_or_create_host(
        db,
        hostname,
        profile_codes,
        os_version=os_version,
        description=description,
        organization_id=organization_id,
        platform=platform,
    )
    next_version = (
        db.scalar(select(func.coalesce(func.max(AnalysisRun.version_number), 0)).where(AnalysisRun.host_id == host.id))
        or 0
    ) + 1

    source_files: list[dict] = []
    for index, (name, raw) in enumerate(upload_files, start=1):
        path, digest = save_upload(host.id, next_version, name, raw, part_index=index if len(upload_files) > 1 else None)
        part = parsed_parts[index - 1][1]
        source_files.append(
            {
                "index": index,
                "filename": name,
                "path": path,
                "sha256": digest,
                "bytes": len(raw),
                "row_count": part.row_count,
                "unique_event_count": len(part.unique_event_ids),
                "encoding": part.encoding,
                "delimiter": part.delimiter,
            }
        )

    primary = source_files[0]
    display_name = (
        primary["filename"]
        if len(source_files) == 1
        else f"{len(source_files)} файлов ({primary['filename']} … {source_files[-1]['filename']})"
    )

    requirements, baseline_versions = _load_requirements(db, profile_codes)
    catalog = _load_catalog(db)
    detected = [
        Detected(event_id=item.event_id, channel=item.channel, provider=item.provider) for item in parsed.detected
    ]
    result = analyze(detected, requirements, catalog)

    previous = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.host_id == host.id)
        .order_by(AnalysisRun.version_number.desc())
        .limit(1)
    )

    run = AnalysisRun(
        host_id=host.id,
        version_number=next_version,
        os_version=os_version or host.os_version,
        description=description,
        csv_path=primary["path"],
        csv_sha256=primary["sha256"],
        original_filename=display_name,
        source_files=source_files,
        file_count=len(source_files),
        row_count=parsed.row_count,
        unique_event_count=len(parsed.unique_event_ids),
        delimiter=parsed.delimiter,
        encoding=parsed.encoding,
        compliance_score=result.score.percent,
        weight_present=result.score.weight_present,
        weight_total=result.score.weight_total,
        present_count=result.present_count,
        missing_count=result.missing_count,
        missing_optional_count=result.missing_optional_count,
        unknown_count=result.unknown_count,
        out_of_baseline_count=result.out_of_baseline_count,
        not_applicable_count=result.not_applicable_count,
        critical_missing=result.critical_missing,
        high_missing=result.high_missing,
        medium_missing=result.medium_missing,
        low_missing=result.low_missing,
        ambiguous_count=result.ambiguous_count,
        baseline_fingerprint=result.fingerprint,
        profile_codes=list(profile_codes),
        baseline_versions=baseline_versions,
        import_errors=[
            {"line": err.line, "message": err.message, "raw": err.raw} for err in parsed.errors
        ]
        + (
            [{"line": 0, "message": f"Всего проблемных строк: {parsed.error_count}", "raw": ""}]
            if parsed.error_count > len(parsed.errors)
            else []
        ),
        status="completed",
    )
    db.add(run)
    db.flush()

    for finding in result.findings:
        event = AnalysisEvent(
            run_id=run.id,
            status=finding.status,
            event_id=finding.event_id,
            channel=finding.channel,
            provider=finding.provider,
            name=finding.name,
            severity=finding.severity,
            mandatory=finding.mandatory,
            applicable=finding.applicable,
            category=finding.category,
            subcategory=finding.subcategory,
            description=finding.description,
            inclusion_reason=finding.inclusion_reason,
            absence_impact=finding.absence_impact,
            audit_recommendation=finding.audit_recommendation,
            doc_url=finding.doc_url,
            source=finding.source,
            mitre_technique_id=finding.mitre_technique_id,
            ambiguity=finding.ambiguity,
            ambiguity_note=finding.ambiguity_note,
            profile_codes=finding.profile_codes,
            catalog_id=finding.catalog_id,
            requirement_key=finding.requirement_key or requirement_key(finding.event_id, finding.channel, finding.provider),
        )
        db.add(event)
        db.flush()
        if finding.status == "missing" and finding.mandatory and finding.applicable:
            for item in recommend(finding.channel, finding.provider, finding.audit_recommendation, finding.event_id):
                db.add(
                    Recommendation(
                        run_id=run.id,
                        analysis_event_id=event.id,
                        event_id=finding.event_id,
                        category=item["category"],
                        text=item["text"],
                        basis=item["basis"],
                    )
                )
            db.add(
                Recommendation(
                    run_id=run.id,
                    analysis_event_id=event.id,
                    event_id=finding.event_id,
                    category="infrastructure",
                    text=ABSENCE_DISCLAIMER,
                    basis="disclaimer",
                )
            )

    detected_rows = [
        {
            "event_id": item.event_id,
            "channel": item.channel,
            "provider": item.provider,
            "name": "",
            "key": requirement_key(item.event_id, item.channel, item.provider),
        }
        for item in detected
    ]
    if rules is not None:
        detected_rows.append({"rule_mode": True})
        detected_rows.extend({"rule_name": name} for name in rules if str(name).strip())
    snapshot_payload = {
        "detected": detected_rows,
        "requirements": _requirement_snapshot(requirements),
        "baseline_versions": baseline_versions,
    }
    db.add(
        AnalysisSnapshot(
            run_id=run.id,
            detected=snapshot_payload["detected"],
            requirements=snapshot_payload["requirements"],
            baseline_versions=baseline_versions,
        )
    )

    prev_snapshot = None
    prev_score = None
    if previous and previous.snapshot:
        prev_snapshot = {
            "detected": previous.snapshot.detected,
            "requirements": previous.snapshot.requirements,
            "baseline_versions": previous.snapshot.baseline_versions,
        }
        prev_score = previous.compliance_score
    diff_payload = compare_snapshots(prev_snapshot, snapshot_payload, prev_score, run.compliance_score)
    run.score_delta = diff_payload.get("score_delta")
    run.regression_count = len(diff_payload.get("regressions") or [])
    db.add(
        AnalysisDiff(
            run_id=run.id,
            base_run_id=previous.id if previous else None,
            is_auto=True,
            baseline_changed=bool(diff_payload.get("baseline_changed")),
            score_delta=diff_payload.get("score_delta"),
            payload=diff_payload,
        )
    )

    write_audit(
        db,
        "analysis.created",
        entity_type="analysis_run",
        entity_id=run.id,
        details={
            "hostname": host.hostname,
            "version": next_version,
            "score": run.compliance_score,
            "file_count": len(source_files),
        },
    )
    db.commit()
    db.refresh(run)
    return run


def serialize_run(run: AnalysisRun) -> dict:
    host = run.host
    return {
        "id": run.id,
        "host_id": run.host_id,
        "hostname": host.hostname if host else None,
        "version_number": run.version_number,
        "uploaded_at": run.uploaded_at,
        "analyzed_at": run.analyzed_at,
        "os_version": run.os_version,
        "description": run.description,
        "original_filename": run.original_filename,
        "source_files": getattr(run, "source_files", None) or [],
        "file_count": getattr(run, "file_count", None) or 1,
        "row_count": run.row_count,
        "unique_event_count": run.unique_event_count,
        "compliance_score": run.compliance_score,
        "weight_present": run.weight_present,
        "weight_total": run.weight_total,
        "present_count": run.present_count,
        "missing_count": run.missing_count,
        "missing_optional_count": run.missing_optional_count,
        "unknown_count": run.unknown_count,
        "out_of_baseline_count": run.out_of_baseline_count,
        "not_applicable_count": run.not_applicable_count,
        "critical_missing": run.critical_missing,
        "high_missing": run.high_missing,
        "medium_missing": run.medium_missing,
        "low_missing": run.low_missing,
        "ambiguous_count": run.ambiguous_count,
        "score_delta": run.score_delta,
        "regression_count": run.regression_count,
        "profile_codes": run.profile_codes or [],
        "baseline_versions": run.baseline_versions or {},
        "import_errors": run.import_errors or [],
        "status": run.status,
        "compliance_status": compliance_status(run.compliance_score, run.critical_missing, run.high_missing),
    }


def _effective_oac_role(host: Host) -> str:
    from app.services.oac_compliance import resolve_oac_role

    codes = [assignment.profile.code for assignment in host.assignments if assignment.profile is not None]
    return resolve_oac_role(getattr(host, "oac_role", None), codes)


def serialize_host(host: Host) -> dict:
    runs = sorted(host.runs, key=lambda item: item.version_number, reverse=True)
    latest = runs[0] if runs else None
    previous = runs[1] if len(runs) > 1 else None
    score_delta = None
    if latest and previous and latest.compliance_score is not None and previous.compliance_score is not None:
        score_delta = round(latest.compliance_score - previous.compliance_score, 2)
    return {
        "id": host.id,
        "hostname": host.hostname,
        "platform": getattr(host, "platform", None) or "linux",
        "os_version": host.os_version,
        "description": host.description,
        "siem_host_ip": getattr(host, "siem_host_ip", None),
        "oac_role": getattr(host, "oac_role", None),
        "oac_role_effective": _effective_oac_role(host),
        "created_at": host.created_at,
        "updated_at": host.updated_at,
        "profiles": [
            {"id": assignment.profile.id, "code": assignment.profile.code, "name": assignment.profile.name}
            for assignment in host.assignments
            if assignment.profile is not None
        ],
        "last_score": latest.compliance_score if latest else None,
        "last_analyzed_at": latest.analyzed_at if latest else None,
        "last_critical_missing": latest.critical_missing if latest else 0,
        "last_high_missing": latest.high_missing if latest else 0,
        "score_delta": score_delta if score_delta is not None else (latest.score_delta if latest else None),
        "compliance_status": (
            compliance_status(latest.compliance_score, latest.critical_missing, latest.high_missing)
            if latest
            else "no_data"
        ),
        "version_count": len(runs),
    }
