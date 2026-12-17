"""OAC Order №130 (as amended by №98) — Windows OS event coverage overlay.

Read-only: compares detected Event IDs from existing analysis snapshots
against a static mapping derived from §3.1 (операционные системы).
Does not write to the database or alter baselines/catalog.
"""

from __future__ import annotations

from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import AnalysisRun, Host, HostProfileAssignment

# Official sources (link-only; PDFs are not bundled).
OAC_SOURCES = [
    {
        "id": "130",
        "title": "Приказ ОАЦ № 130 от 25.07.2023",
        "url": "https://www.oac.gov.by/public/content/files/files/law/prikaz-oac/2023%20-%20130.pdf",
        "note": "Базовые требования к событиям кибербезопасности (в т.ч. §3.1 для ОС).",
    },
    {
        "id": "98",
        "title": "Приказ ОАЦ № 98 от 27.05.2026",
        "url": "https://www.oac.gov.by/public/content/files/files/law/prikaz-oac/2026-98.pdf",
        "note": "Изменения к №130: в т.ч. аудит команд/скриптов при запуске процессов, журналы DNS.",
    },
]

# Canonical Event ID set for §3.1 (customer-approved mapping).
# A category stays "covered" when at least one mapped Event ID is present.
# The score itself is the share of mapped Event IDs that were detected, not the share of categories.
OAC_OS_CATEGORIES: list[dict] = [
    {
        "id": "os.system_process",
        "clause": "3.1",
        "title": "Запуск и (или) остановка системы и (или) процессов",
        "orders": ["130", "98"],
        "event_ids": [4608, 4826, 12, 13, 41, 1074, 6005, 6006, 6008, 4688, 4689, 1],
        "notes": "№98: 4688 с Include command line; Sysmon 1 — Process Create. 4608 (Windows is starting up) обязателен для сбора. 4609 в перечень не входит: журнал Security закрывается раньше, чем событие успевает записаться.",
        "extra_event_ids": [],
    },
    {
        "id": "os.removable_peripheral",
        "clause": "3.1",
        "title": "Подключение съёмных носителей и периферии к портам ввода/вывода",
        "orders": ["130", "98"],
        "event_ids": [6416],
        "notes": "PnP: новое устройство подключено к системе.",
        "extra_event_ids": [],
    },
    {
        "id": "os.software_change",
        "clause": "3.1",
        "title": "Установка и удаление ПО, изменение компонентов",
        "orders": ["130", "98"],
        "event_ids": [1033, 1034, 11707, 11728],
        "notes": "Windows Installer / MSI (Application).",
        "extra_event_ids": [],
    },
    {
        "id": "os.authentication",
        "clause": "3.1",
        "title": "Аутентификация (вход/выход), успешные и неуспешные попытки",
        "orders": ["130", "98"],
        "event_ids": [4624, 4625, 4634, 4647, 21, 25, 4771, 4776, 4778, 4779],
        "notes": "Logon/Logoff, Kerberos/NTLM, RDP session reconnect/disconnect (21/25). 4771 требуется только контроллеру домена.",
        "extra_event_ids": [],
    },
    {
        "id": "os.privileged",
        "clause": "3.1",
        "title": "Использование привилегированных учётных записей",
        "orders": ["130", "98"],
        "event_ids": [4672, 4673],
        "notes": "Special privileges assigned / privileged service called.",
        "extra_event_ids": [],
    },
    {
        "id": "os.account_mgmt",
        "clause": "3.1",
        "title": "Создание, удаление, модификация учётных записей",
        "orders": ["130", "98"],
        "event_ids": [4720, 4722, 4726, 4738, 4725, 4740, 4723, 4724, 4741, 4728, 4732, 4756],
        "notes": "User/computer accounts + group membership (4728/4732/4756). 4741, 4728 и 4756 требуются только контроллеру домена.",
        "extra_event_ids": [],
    },
    {
        "id": "os.failed_actions",
        "clause": "3.1",
        "title": "Неудавшиеся или отменённые действия пользователя и (или) процессы",
        "orders": ["130", "98"],
        "event_ids": [4656, 4674],
        "notes": "Handle to object requested / operation attempted on privileged object.",
        "extra_event_ids": [],
    },
    {
        "id": "os.scheduler",
        "clause": "3.1",
        "title": "Создание или изменение заданий планировщика",
        "orders": ["130", "98"],
        "event_ids": [4698, 4699, 4700, 4701, 4702],
        "notes": "Scheduled Task created/deleted/enabled/disabled/updated.",
        "extra_event_ids": [],
    },
    {
        "id": "os.services",
        "clause": "3.1",
        "title": "Установка, удаление, перезапуск, ошибки запуска службы/сервиса",
        "orders": ["130", "98"],
        "event_ids": [7045, 4697, 7000, 7001, 7009, 7011, 7023, 7031, 7034, 7036],
        "notes": "Service installed (7045/4697) + Service Control Manager errors/state.",
        "extra_event_ids": [],
    },
    {
        "id": "os.config_network",
        "clause": "3.1",
        "title": "Изменение системной конфигурации, сетевых настроек и МСЭ",
        "orders": ["130", "98"],
        "event_ids": [5447, 4946, 4947, 4948, 4949, 4950, 4954, 4956, 4957, 4958],
        "notes": "WFP filter change + Windows Firewall rule/setting changes.",
        "extra_event_ids": [],
    },
    {
        "id": "os.security_settings",
        "clause": "3.1",
        "title": "Изменение или попытки изменения настроек и средств управления защитой",
        "orders": ["130", "98"],
        "event_ids": [4819, 4719, 6144, 6145],
        "notes": "4719 — локальная политика аудита. 4819, 6144 и 6145 требуются контроллеру и ПК в домене.",
        "extra_event_ids": [],
    },
    {
        "id": "os.dns",
        "clause": "3.1",
        "title": "Ведение журналов DNS-запросов",
        "orders": ["130", "98"],
        "event_ids": [22],
        "notes": "Sysmon Event ID 22 (DNS query). №98 требует журналы DNS-запросов.",
        "extra_event_ids": [],
    },
]

# Flat unique list for tests / export.
OAC_REQUIRED_EVENT_IDS: tuple[int, ...] = tuple(
    dict.fromkeys(eid for cat in OAC_OS_CATEGORIES for eid in cat["event_ids"])
)


def oac_catalog() -> dict:
    return {
        "scope": "windows_os",
        "clause": "3.1",
        "description": (
            "Оценка покрытия требований Приказа ОАЦ №130 (с изм. №98) "
            "для операционных систем по наличию характерных Windows Event ID "
            "в уже загруженных CSV/анализах. База данных и baseline не изменяются."
        ),
        "sources": OAC_SOURCES,
        "required_event_ids": list(OAC_REQUIRED_EVENT_IDS),
        "categories": [
            {
                "id": c["id"],
                "clause": c["clause"],
                "title": c["title"],
                "orders": c["orders"],
                "event_ids": list(c["event_ids"]),
                "extra_event_ids": list(c.get("extra_event_ids") or []),
                "notes": c.get("notes") or "",
            }
            for c in OAC_OS_CATEGORIES
        ],
    }


def _all_mapped_ids(category: dict) -> list[int]:
    ids = list(category.get("event_ids") or [])
    ids.extend(category.get("extra_event_ids") or [])
    # preserve order, unique
    seen: set[int] = set()
    out: list[int] = []
    for eid in ids:
        if eid not in seen:
            seen.add(eid)
            out.append(int(eid))
    return out


# Events a workgroup PC cannot emit. 4771/4741/4728/4756 are written only on a DC.
# 4819/6144/6145 are group-policy events of a domain-joined computer.
DC_ONLY_EVENT_IDS = frozenset({4771, 4741, 4728, 4756})
DOMAIN_MEMBER_EVENT_IDS = frozenset({4819, 6144, 6145})
OAC_ROLES = ("domain_controller", "domain_member", "standalone")
OAC_ROLE_LABELS = {
    "domain_controller": "Контроллер домена",
    "domain_member": "ПК в домене",
    "standalone": "ПК не в домене",
}


def validate_oac_role(value: str) -> str:
    role = (value or "").strip().lower()
    if role not in OAC_ROLES:
        raise ValueError("Роль ОАЦ: контроллер домена, ПК в домене или ПК не в домене.")
    return role


def resolve_oac_role(stored: str | None, profile_codes: Iterable[str]) -> str:
    raw = (stored or "").strip().lower()
    if raw in OAC_ROLES:
        return raw
    codes = {str(code) for code in profile_codes}
    if "domain_controller" in codes:
        return "domain_controller"
    if "member_server" in codes:
        return "domain_member"
    return "standalone"


def _applicable_ids(mapped: list[int], role: str) -> list[int]:
    out: list[int] = []
    for eid in mapped:
        if eid in DC_ONLY_EVENT_IDS and role != "domain_controller":
            continue
        if eid in DOMAIN_MEMBER_EVENT_IDS and role == "standalone":
            continue
        out.append(eid)
    return out


def _required_event_ids(role: str = "domain_controller") -> list[int]:
    seen: set[int] = set()
    out: list[int] = []
    for cat in OAC_OS_CATEGORIES:
        for eid in _applicable_ids(_all_mapped_ids(cat), role):
            if eid not in seen:
                seen.add(eid)
                out.append(eid)
    return out


def evaluate_detected(detected: Iterable[int], role: str = "domain_controller") -> dict:
    role = role if role in OAC_ROLES else "domain_controller"
    present = {int(x) for x in detected}
    categories_out: list[dict] = []
    covered = 0
    gaps = 0
    for cat in OAC_OS_CATEGORIES:
        mapped = _applicable_ids(_all_mapped_ids(cat), role)
        hit = sorted(eid for eid in mapped if eid in present)
        missing = sorted(eid for eid in mapped if eid not in present)
        if not mapped:
            status = "not_applicable"
        elif hit:
            status = "covered"
            covered += 1
        else:
            status = "gap"
            gaps += 1
        categories_out.append(
            {
                "id": cat["id"],
                "clause": cat["clause"],
                "title": cat["title"],
                "orders": cat["orders"],
                "status": status,
                "event_ids": mapped,
                "present_event_ids": hit,
                "missing_event_ids": missing,
                "notes": cat.get("notes") or "",
            }
        )
    required = _required_event_ids(role)
    present_required = [eid for eid in required if eid in present]
    required_count = len(required)
    present_count = len(present_required)
    score = round(100.0 * present_count / required_count, 2) if required_count else 0.0
    return {
        "score": score,
        "oac_role": role,
        "oac_role_label": OAC_ROLE_LABELS[role],
        "covered_count": covered,
        "gap_count": gaps,
        "category_count": len(OAC_OS_CATEGORIES),
        "present_event_count": present_count,
        "required_event_count": required_count,
        "missing_event_count": required_count - present_count,
        "detected_count": len(present),
        "categories": categories_out,
        "sources": OAC_SOURCES,
    }


def _detected_from_run(run: AnalysisRun | None) -> set[int]:
    if run is None or run.snapshot is None:
        return set()
    detected = run.snapshot.detected or []
    out: set[int] = set()
    for item in detected:
        if isinstance(item, dict) and item.get("event_id") is not None:
            try:
                out.add(int(item["event_id"]))
            except (TypeError, ValueError):
                continue
    return out


def _host_profile_codes(host: Host | None) -> list[str]:
    if host is None:
        return []
    return [assignment.profile.code for assignment in host.assignments if assignment.profile is not None]


def _host_oac_role(host: Host | None) -> str:
    if host is None:
        return "standalone"
    return resolve_oac_role(getattr(host, "oac_role", None), _host_profile_codes(host))


def evaluate_run(run: AnalysisRun) -> dict:
    result = evaluate_detected(_detected_from_run(run), role=_host_oac_role(run.host))
    result["host_id"] = run.host_id
    result["hostname"] = run.host.hostname if run.host else None
    result["run_id"] = run.id
    result["version_number"] = run.version_number
    return result


def evaluate_org(db: Session, organization_id: str) -> dict:
    hosts = list(
        db.scalars(
            select(Host)
            .where(Host.organization_id == organization_id)
            .options(
                selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
                selectinload(Host.runs).selectinload(AnalysisRun.snapshot),
                selectinload(Host.runs).selectinload(AnalysisRun.host),
            )
            .order_by(Host.hostname)
        ).all()
    )
    host_rows: list[dict] = []
    for host in hosts:
        latest = sorted(host.runs, key=lambda run: run.version_number, reverse=True)
        run = latest[0] if latest else None
        role = _host_oac_role(host)
        required_for_role = _required_event_ids(role)
        if run is None:
            host_rows.append(
                {
                    "host_id": host.id,
                    "hostname": host.hostname,
                    "oac_role": role,
                    "oac_role_label": OAC_ROLE_LABELS[role],
                    "run_id": None,
                    "version_number": None,
                    "score": None,
                    "covered_count": 0,
                    "gap_count": len(OAC_OS_CATEGORIES),
                    "present_event_count": 0,
                    "required_event_count": len(required_for_role),
                    "missing_event_count": len(required_for_role),
                    "status": "no_data",
                    "gap_categories": [c["id"] for c in OAC_OS_CATEGORIES],
                }
            )
            continue
        ev = evaluate_run(run)
        gaps = [c["id"] for c in ev["categories"] if c["status"] == "gap"]
        host_rows.append(
            {
                "host_id": host.id,
                "hostname": host.hostname,
                "oac_role": ev["oac_role"],
                "oac_role_label": ev["oac_role_label"],
                "run_id": run.id,
                "version_number": run.version_number,
                "score": ev["score"],
                "covered_count": ev["covered_count"],
                "gap_count": ev["gap_count"],
                "present_event_count": ev["present_event_count"],
                "required_event_count": ev["required_event_count"],
                "missing_event_count": ev["missing_event_count"],
                "status": "ok" if ev["missing_event_count"] == 0 else "gaps",
                "gap_categories": gaps,
                "categories": ev["categories"],
            }
        )

    scored = [h for h in host_rows if h["score"] is not None]
    avg = round(sum(h["score"] for h in scored) / len(scored), 2) if scored else None
    return {
        "organization_id": organization_id,
        "scope": "windows_os",
        "sources": OAC_SOURCES,
        "catalog": oac_catalog(),
        "host_count": len(host_rows),
        "analyzed_host_count": len(scored),
        "average_score": avg,
        "hosts_with_gaps": sum(1 for h in host_rows if h.get("score") is None or (h.get("missing_event_count") or 0) > 0),
        "hosts": host_rows,
        "read_only": True,
        "db_safe": True,
        "message": "Оценка только по уже загруженным Event ID. Таблицы БД и baseline не изменяются.",
    }
