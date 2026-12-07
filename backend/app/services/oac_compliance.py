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

# Indicative Windows Event IDs that evidence each §3.1 category when present in SIEM/CSV export.
# A category is "covered" if at least one mapped Event ID was detected on the host/run.
OAC_OS_CATEGORIES: list[dict] = [
    {
        "id": "os.system_process",
        "clause": "3.1",
        "title": "Запуск и (или) остановка системы и (или) процессов",
        "orders": ["130", "98"],
        "event_ids": [4608, 4609, 1100, 4688, 4689],
        "notes": "№98: запуск процессов — с записью аудита команд/скриптов (4688 + Include command line; PowerShell 4104).",
        "extra_event_ids": [4104],
    },
    {
        "id": "os.removable_peripheral",
        "clause": "3.1",
        "title": "Подключение съёмных носителей и периферии к портам ввода/вывода",
        "orders": ["130", "98"],
        "event_ids": [6416, 6423, 6424],
        "notes": "PnP / устройство подключено. Дополнительно смотрите журналы USB/DeviceSetupManager.",
        "extra_event_ids": [],
    },
    {
        "id": "os.software_change",
        "clause": "3.1",
        "title": "Установка и удаление ПО, изменение компонентов",
        "orders": ["130", "98"],
        "event_ids": [1033, 1034, 11707, 11724, 4688],
        "notes": "MSI Installer / Application log; частично Process Creation.",
        "extra_event_ids": [],
    },
    {
        "id": "os.authentication",
        "clause": "3.1",
        "title": "Аутентификация (вход/выход), успешные и неуспешные попытки",
        "orders": ["130", "98"],
        "event_ids": [4624, 4625, 4634, 4647, 4648, 4776, 4768, 4769, 4771],
        "notes": "Локальный и доменный вход; Kerberos/NTLM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.privileged",
        "clause": "3.1",
        "title": "Использование привилегированных учётных записей",
        "orders": ["130", "98"],
        "event_ids": [4672, 4964],
        "notes": "Special privileges / Special Groups.",
        "extra_event_ids": [],
    },
    {
        "id": "os.account_mgmt",
        "clause": "3.1",
        "title": "Создание, удаление, модификация учётных записей",
        "orders": ["130", "98"],
        "event_ids": [4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740, 4781],
        "notes": "User Account Management.",
        "extra_event_ids": [],
    },
    {
        "id": "os.failed_actions",
        "clause": "3.1",
        "title": "Неудавшиеся или отменённые действия пользователя и (или) процессы",
        "orders": ["130", "98"],
        "event_ids": [4656, 4673, 4674, 4688],
        "notes": "Отказы доступа / привилегий; смотрите Failure-аудит.",
        "extra_event_ids": [],
    },
    {
        "id": "os.scheduler",
        "clause": "3.1",
        "title": "Создание или изменение заданий планировщика",
        "orders": ["130", "98"],
        "event_ids": [4698, 4699, 4700, 4701, 4702],
        "notes": "Other Object Access Events → Scheduled Task.",
        "extra_event_ids": [],
    },
    {
        "id": "os.services",
        "clause": "3.1",
        "title": "Установка, удаление, перезапуск, ошибки запуска службы/сервиса",
        "orders": ["130", "98"],
        "event_ids": [4697, 7040, 7034, 7036, 7045],
        "notes": "Security 4697/7045 + System Service Control Manager.",
        "extra_event_ids": [],
    },
    {
        "id": "os.config_network",
        "clause": "3.1",
        "title": "Изменение системной конфигурации, сетевых настроек и МСЭ",
        "orders": ["130", "98"],
        "event_ids": [4946, 4947, 4948, 4950, 4954, 4956, 5447],
        "notes": "Windows Filtering Platform / firewall policy changes.",
        "extra_event_ids": [],
    },
    {
        "id": "os.security_settings",
        "clause": "3.1",
        "title": "Изменение или попытки изменения настроек и средств управления защитой",
        "orders": ["130", "98"],
        "event_ids": [4719, 1102, 4713, 4907, 4902],
        "notes": "Audit policy / security log cleared / policy change.",
        "extra_event_ids": [],
    },
    {
        "id": "os.dns",
        "clause": "3.1",
        "title": "Ведение журналов DNS-запросов",
        "orders": ["130", "98"],
        "event_ids": [256, 257, 258, 259],
        "notes": "№98 явно требует журналы DNS. DNS Server Analytical / клиентский лог; также Sysmon 22.",
        "extra_event_ids": [22],
    },
]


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


def evaluate_detected(detected: Iterable[int]) -> dict:
    present = {int(x) for x in detected}
    categories_out: list[dict] = []
    covered = 0
    for cat in OAC_OS_CATEGORIES:
        mapped = _all_mapped_ids(cat)
        hit = sorted(eid for eid in mapped if eid in present)
        missing = sorted(eid for eid in mapped if eid not in present)
        status = "covered" if hit else "gap"
        if status == "covered":
            covered += 1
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
    total = len(OAC_OS_CATEGORIES)
    score = round(100.0 * covered / total, 2) if total else 0.0
    return {
        "score": score,
        "covered_count": covered,
        "gap_count": total - covered,
        "category_count": total,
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


def evaluate_run(run: AnalysisRun) -> dict:
    result = evaluate_detected(_detected_from_run(run))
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
        if run is None:
            host_rows.append(
                {
                    "host_id": host.id,
                    "hostname": host.hostname,
                    "run_id": None,
                    "version_number": None,
                    "score": None,
                    "covered_count": 0,
                    "gap_count": len(OAC_OS_CATEGORIES),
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
                "run_id": run.id,
                "version_number": run.version_number,
                "score": ev["score"],
                "covered_count": ev["covered_count"],
                "gap_count": ev["gap_count"],
                "status": "ok" if ev["gap_count"] == 0 else "gaps",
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
        "hosts_with_gaps": sum(1 for h in host_rows if (h.get("gap_count") or 0) > 0),
        "hosts": host_rows,
        "read_only": True,
        "db_safe": True,
        "message": "Оценка только по уже загруженным Event ID. Таблицы БД и baseline не изменяются.",
    }
