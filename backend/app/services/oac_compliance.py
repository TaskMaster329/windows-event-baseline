"""OAC Order №130 (as amended by №98) — Linux OS coverage overlay (§3.1).

Read-only: compares detected SIEM correlation rules from analysis snapshots
against bindings for §3.1 (операционные системы Linux).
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

# Категории §3.1. Числовые event_ids оставлены только как устаревший fallback;
# рабочая оценка LEBA — по привязанным правилам SIEM (rule mode).
OAC_OS_CATEGORIES: list[dict] = [
    {
        "id": "os.system_process",
        "clause": "3.1",
        "title": "Запуск и (или) остановка системы и (или) процессов",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: reboot/shutdown, запуск процессов и скриптов. Покрытие — правилами SIEM из ClickHouse.",
        "extra_event_ids": [],
    },
    {
        "id": "os.removable_peripheral",
        "clause": "3.1",
        "title": "Подключение съёмных носителей и периферии к портам ввода/вывода",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: USB/CDROM и съёмные носители. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.software_change",
        "clause": "3.1",
        "title": "Установка и удаление ПО, изменение компонентов",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: пакетные менеджеры, установка/удаление ПО. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.authentication",
        "clause": "3.1",
        "title": "Аутентификация (вход/выход), успешные и неуспешные попытки",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: SSH, локальный login, SSO. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.privileged",
        "clause": "3.1",
        "title": "Использование привилегированных учётных записей",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: sudo, capabilities, SUID/SGID, привилегированные группы. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.account_mgmt",
        "clause": "3.1",
        "title": "Создание, удаление, модификация учётных записей",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: useradd/userdel, смена групп и парольной политики. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.failed_actions",
        "clause": "3.1",
        "title": "Неудавшиеся или отменённые действия пользователя и (или) процессы",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: отказы доступа, brute force, блокировки. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.scheduler",
        "clause": "3.1",
        "title": "Создание или изменение заданий планировщика",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: cron и таймеры. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.services",
        "clause": "3.1",
        "title": "Установка, удаление, перезапуск, ошибки запуска службы/сервиса",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: systemd unit'ы и сервисы. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.config_network",
        "clause": "3.1",
        "title": "Изменение системной конфигурации, сетевых настроек и МСЭ",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: сеть, firewall/nftables/iptables. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.security_settings",
        "clause": "3.1",
        "title": "Изменение или попытки изменения настроек и средств управления защитой",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "Linux: auditd, журналы, SSH/hardening, сокрытие следов. Покрытие — правилами SIEM.",
        "extra_event_ids": [],
    },
    {
        "id": "os.dns",
        "clause": "3.1",
        "title": "Ведение журналов DNS-запросов",
        "orders": ["130", "98"],
        "event_ids": [],
        "notes": "№98: журналы DNS-запросов. Покрытие — правилами SIEM по DNS на Linux.",
        "extra_event_ids": [],
    },
]

# Linux rule-mode categories (event_ids empty). Alias kept for existing helpers/tests.
LINUX_OAC_CATEGORIES = OAC_OS_CATEGORIES

# Windows Event ID mapping (WEBA / v1.7.11 including mandatory 4608).
WINDOWS_OAC_CATEGORIES: list[dict] = [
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

# Flat unique list for tests / export (Linux rule mode → empty).
OAC_REQUIRED_EVENT_IDS: tuple[int, ...] = tuple(
    dict.fromkeys(eid for cat in LINUX_OAC_CATEGORIES for eid in cat["event_ids"])
)
WINDOWS_OAC_REQUIRED_EVENT_IDS: tuple[int, ...] = tuple(
    dict.fromkeys(eid for cat in WINDOWS_OAC_CATEGORIES for eid in cat["event_ids"])
)


def _normalize_platform(platform: str | None) -> str:
    raw = (platform or "linux").strip().lower()
    if raw in {"windows", "weba", "win"}:
        return "windows"
    return "linux"


def _categories_for(platform: str | None) -> list[dict]:
    return WINDOWS_OAC_CATEGORIES if _normalize_platform(platform) == "windows" else LINUX_OAC_CATEGORIES


def oac_catalog(platform: str | None = "linux") -> dict:
    platform = _normalize_platform(platform)
    if platform == "windows":
        return {
            "scope": "windows_os",
            "clause": "3.1",
            "platform": "windows",
            "description": (
                "Оценка покрытия требований Приказа ОАЦ №130 (с изм. №98) "
                "для операционных систем по наличию характерных Windows Event ID "
                "в уже загруженных анализах. База данных и baseline не изменяются."
            ),
            "sources": OAC_SOURCES,
            "required_event_ids": list(WINDOWS_OAC_REQUIRED_EVENT_IDS),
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
                for c in WINDOWS_OAC_CATEGORIES
            ],
        }

    bindings = {
        cat_id: list(OAC_RULE_BINDINGS.get(cat_id, []))
        for cat_id in _category_ids()
    }
    return {
        "scope": "linux_os",
        "clause": "3.1",
        "platform": "linux",
        "description": (
            "Оценка покрытия требований Приказа ОАЦ №130 (с изм. №98) "
            "для Linux-хостов по привязанным правилам корреляции SIEM из ClickHouse. "
            "База данных и baseline не изменяются."
        ),
        "sources": OAC_SOURCES,
        "required_event_ids": list(OAC_REQUIRED_EVENT_IDS),
        "rule_count": len(bound_rule_names_from(bindings)),
        "bindings": bindings,
        "categories": [
            {
                "id": c["id"],
                "clause": c["clause"],
                "title": c["title"],
                "orders": c["orders"],
                "event_ids": list(c["event_ids"]),
                "extra_event_ids": list(c.get("extra_event_ids") or []),
                "rules": list(bindings.get(c["id"], [])),
                "notes": c.get("notes") or "",
            }
            for c in LINUX_OAC_CATEGORIES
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
# ClickHouse correlation rules bound to §3.1 (fixed from live mapping on 65.8).
# Unlisted / empty categories stay visible and do not affect the score.
OAC_RULE_BINDINGS: dict[str, list[str]] = {
    "os.system_process": [
        "System Shutdown or Reboot copy",
        "[Execution] Auditd Create file from scripts cop",
        "[Execution] Shell script creation, chmod and execution copy",
        "[Subrule] Execute sh script copy",
        "[Subrule] Shell script creation copy",
        "[Defense Evasion] Linux Process Masquerading copy",
        "[Impact] Suspicious encryption utilities copy",
    ],
    "os.removable_peripheral": [
        "[98] Possible cdrom or usb connection copy",
    ],
    "os.software_change": [
        "[98] Installing uninstalling software copy",
        "[Impact] Filesystem wipe copy",
    ],
    "os.authentication": [
        "[98] Failed SSH logging copy",
        "Keycloak mulitple unsuccessfull authentication copy",
        "Realm master succesfull authentication copy",
        "Vaultwarden many failed login copy",
        "Vaultwarden success admin logging copy",
        "[98] Failed SSH with invalid user copy",
        "[98] Failed interactive logon copy",
        "[98] Interactive login copy",
    ],
    "os.privileged": [
        "[98] Escalate privilege copy",
        "[98] A user account was added to group copy",
        "[98] A user account was added to sudo group copy",
        "[Privilege Escalation] Linux capabilities discovery copy",
        "[Privilege Escalation] Linux capabilities modification copy",
        "[Privilege Escalation] Suspicious SUID/SGID file creation copy",
        "[Privilege Escalation] Suspicious chmod usage copy",
        "[Discovery] SGID files discovery copy",
        "[Discovery] SUID files discovery copy",
        "[Persistance] SSH authorized keys deletion copy",
        "[Persistance] SSH authorized keys modification copy",
        "• [Credential Access] SSH private key access copy",
    ],
    "os.account_mgmt": [
        "[98] A user account was added to sudo group copy",
        "[98] A user account was deleted copy",
        "[98] An account was changed copy",
        "98] A user account was added to group copy",
        "[98] A user account was created copy",
        "[Persistence] Linux Local Account Creation copy",
        "[Discovery] Password policy discovery copy",
        "[Discovery] Password policy discovery with chage copy",
    ],
    "os.failed_actions": [
        "Fail2ban ban address copy",
        "Vaultwarden many failed login copy",
        "[98] Failed SSH logging copy",
        "[98] Failed SSH with invalid user copy",
        "[98] Failed interactive logon copy",
        "• Keycloak mulitple unsuccessfull authentication copy",
        "[Credential Access] Brute Force copy",
        "[Credential Access] Password Spraying copy",
        "[Discovery] Port Scanning copy",
        "[Discovery] Network Service Discovery copy",
        "[Impact] DDOS Detection copy",
    ],
    "os.scheduler": [
        "[98] A scheduled task was updated copy",
        "[Persistence] Cron modification copy",
    ],
    "os.services": [
        "Fail2ban ban address copy",
        "Keycloak mulitple unsuccessfull authentication copy",
        "[Persistence] Systemd service creation or modification copy",
        "[Defense Evasion] Firewall disabled copy",
    ],
    "os.config_network": [
        "Fail2ban ban address copy",
        "[Persistence] Systemd service creation or modification copy",
        "Installing uninstalling software copy",
    ],
    "os.security_settings": [
        "[98] Possible critical files read copy",
        "[Credential Access] Search for credentials in filesystem copy",
        "[Defense Evasion] Audit rules modification copy",
        "[Defense Evasion] Delete system logs copy",
        "[Defense Evasion] Detect truncate system journals or history copy",
        "[Defense Evasion] Firewall disabled copy",
        "[Defense Evasion] Bash history deletion copy",
        "[Defense Evasion] Linux Hidden Files and Directories Creation copy",
        "[Defense Evasion] Linux Shell History Suppression copy",
        "[Defense Evasion] Stop journal services copy",
        "[Discovery] Security Software Discovery copy",
        "[Impact] Mass file deletion copy",
        "[Persistance] LD_PRELOAD persistance copy",
        "[Persistance] SSH configs modify copy",
        "[Subrule] Adding execute permission to file copy",
        "[Persistance] Linux Shell Profile Modification copy",
    ],
    "os.dns": [],
}


OAC_RULE_SETTING_KEY = "oac_rule_bindings"


def bound_rule_names_from(bindings: dict[str, list[str]]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for names in bindings.values():
        for name in names:
            if name not in seen:
                seen.add(name)
                out.append(name)
    return out


def bound_rule_names() -> list[str]:
    return bound_rule_names_from(OAC_RULE_BINDINGS)


def _clean_rule_list(value: object, *, label: str) -> list[str]:
    if value is None:
        value = []
    if not isinstance(value, list):
        raise ValueError(f"Для {label} нужен список правил.")
    names: list[str] = []
    seen: set[str] = set()
    for item in value:
        name = str(item or "").strip()
        if not name or name in seen:
            continue
        if len(name) > 512:
            raise ValueError("Имя правила длиннее 512 символов.")
        seen.add(name)
        names.append(name)
        if len(names) > 100:
            raise ValueError("Слишком много правил в одном списке.")
    return names


def _category_ids() -> list[str]:
    return [cat["id"] for cat in OAC_OS_CATEGORIES]


def default_rule_map() -> dict:
    return _legacy_rule_map(
        {cat_id: list(OAC_RULE_BINDINGS.get(cat_id, [])) for cat_id in _category_ids()}
    )


def _legacy_rule_map(bindings: dict[str, list[str]]) -> dict:
    titles = {cat["id"]: cat["title"] for cat in OAC_OS_CATEGORIES}
    groups: list[dict] = []
    attached: dict[str, list[str]] = {cat_id: [] for cat_id in _category_ids()}
    for cat_id, rules in bindings.items():
        if not rules:
            continue
        group_id = "legacy-" + cat_id.replace(".", "-")
        groups.append({"id": group_id, "name": titles.get(cat_id, cat_id), "rules": list(rules)})
        attached[cat_id] = [group_id]
    if not groups:
        return default_rule_map()
    return {"groups": groups, "bindings": attached}


def normalize_rule_map(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("Ожидался объект привязок.")
    known = _category_ids()
    known_set = set(known)
    raw_groups = raw.get("groups")
    if not isinstance(raw_groups, list):
        return _legacy_rule_map(normalize_rule_bindings(raw))
    groups: list[dict] = []
    seen_ids: set[str] = set()
    for item in raw_groups:
        if not isinstance(item, dict):
            raise ValueError("Группа должна быть объектом.")
        group_id = str(item.get("id") or "").strip()
        name = str(item.get("name") or "").strip()
        if not group_id or len(group_id) > 64 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for ch in group_id):
            raise ValueError("Идентификатор группы: латиница, цифры, _ и -, до 64 символов.")
        if group_id in seen_ids:
            raise ValueError(f"Повтор группы: {group_id}")
        if not name or len(name) > 200:
            raise ValueError("У группы нужно имя короче 200 символов.")
        seen_ids.add(group_id)
        groups.append({"id": group_id, "name": name, "rules": _clean_rule_list(item.get("rules"), label=f"группы {name}")})
        if len(groups) > 100:
            raise ValueError("Слишком много групп.")
    source = raw.get("bindings") if isinstance(raw.get("bindings"), dict) else {}
    bindings: dict[str, list[str]] = {cat_id: [] for cat_id in known}
    for key, value in source.items():
        cat_id = str(key)
        if cat_id not in known_set:
            raise ValueError(f"Неизвестный пункт ОАЦ: {cat_id}")
        if value is None:
            value = []
        if not isinstance(value, list):
            raise ValueError(f"Для пункта {cat_id} нужен список групп.")
        chosen: list[str] = []
        for item in value:
            group_id = str(item or "").strip()
            if not group_id or group_id in chosen:
                continue
            if group_id not in seen_ids:
                raise ValueError(f"Пункт {cat_id} ссылается на неизвестную группу {group_id}.")
            chosen.append(group_id)
        bindings[cat_id] = chosen
    return {"groups": groups, "bindings": bindings}


def expand_rule_map(rule_map: dict) -> dict[str, list[str]]:
    by_id = {group["id"]: group["rules"] for group in rule_map["groups"]}
    out: dict[str, list[str]] = {}
    for cat_id in _category_ids():
        names: list[str] = []
        seen: set[str] = set()
        for group_id in rule_map["bindings"].get(cat_id) or []:
            for name in by_id.get(group_id, []):
                if name not in seen:
                    seen.add(name)
                    names.append(name)
        out[cat_id] = names
    return out


def normalize_rule_bindings(raw: object) -> dict[str, list[str]]:
    if not isinstance(raw, dict):
        raise ValueError("Ожидался объект привязок.")
    nested = raw.get("bindings")
    source = nested if isinstance(nested, dict) else raw
    known = [cat["id"] for cat in OAC_OS_CATEGORIES]
    known_set = set(known)
    out: dict[str, list[str]] = {cat_id: [] for cat_id in known}
    for key, value in source.items():
        cat_id = str(key)
        if cat_id not in known_set:
            raise ValueError(f"Неизвестный пункт ОАЦ: {cat_id}")
        out[cat_id] = _clean_rule_list(value, label=f"пункта {cat_id}")
    return out


def get_rule_map(db: Session | None = None) -> dict:
    # Product bindings are fixed in code. Temporary DB overrides are no longer used.
    return default_rule_map()


def get_rule_bindings(db: Session | None = None) -> dict[str, list[str]]:
    return {cat_id: list(OAC_RULE_BINDINGS.get(cat_id, [])) for cat_id in _category_ids()}


def save_rule_map(db: Session, raw: object) -> dict:
    raise ValueError("Привязки правил зафиксированы в продукте и больше не редактируются из UI.")


OAC_ROLES = ("domain_controller", "domain_member", "standalone")
# Default labels = Linux (LEBA). Windows uses WINDOWS_OAC_ROLE_LABELS.
OAC_ROLE_LABELS = {
    "domain_controller": "Центральный сервер",
    "domain_member": "Узел в инфраструктуре",
    "standalone": "Автономный хост",
}
WINDOWS_OAC_ROLE_LABELS = {
    "domain_controller": "Контроллер домена",
    "domain_member": "ПК в домене",
    "standalone": "ПК не в домене",
}


def role_labels(platform: str | None = "linux") -> dict[str, str]:
    if _normalize_platform(platform) == "windows":
        return WINDOWS_OAC_ROLE_LABELS
    return OAC_ROLE_LABELS


def validate_oac_role(value: str) -> str:
    role = (value or "").strip().lower()
    if role not in OAC_ROLES:
        raise ValueError("Роль ОАЦ: центральный сервер / контроллер домена, узел / ПК в домене или автономный хост.")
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


def _required_event_ids(role: str = "domain_controller", platform: str | None = "windows") -> list[int]:
    seen: set[int] = set()
    out: list[int] = []
    for cat in _categories_for(platform):
        for eid in _applicable_ids(_all_mapped_ids(cat), role):
            if eid not in seen:
                seen.add(eid)
                out.append(eid)
    return out


def evaluate_detected(
    detected: Iterable[int],
    role: str = "domain_controller",
    platform: str | None = "windows",
) -> dict:
    """Windows Event ID coverage (WEBA). Linux uses evaluate_rules instead."""
    platform = _normalize_platform(platform)
    labels = role_labels(platform)
    role = role if role in OAC_ROLES else "domain_controller"
    present = {int(x) for x in detected}
    categories = _categories_for(platform)
    categories_out: list[dict] = []
    covered = 0
    gaps = 0
    for cat in categories:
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
    required = _required_event_ids(role, platform=platform)
    present_required = [eid for eid in required if eid in present]
    required_count = len(required)
    present_count = len(present_required)
    score = round(100.0 * present_count / required_count, 2) if required_count else 0.0
    return {
        "score": score,
        "oac_role": role,
        "oac_role_label": labels[role],
        "covered_count": covered,
        "gap_count": gaps,
        "category_count": len(categories),
        "present_event_count": present_count,
        "required_event_count": required_count,
        "missing_event_count": required_count - present_count,
        "detected_count": len(present),
        "categories": categories_out,
        "sources": OAC_SOURCES,
        "platform": platform,
    }


def evaluate_rules(
    rules: Iterable[str],
    role: str = "standalone",
    bindings: dict[str, list[str]] | None = None,
) -> dict:
    """Score only §3.1 items that already have a correlation-rule binding."""
    role = role if role in OAC_ROLES else "standalone"
    table = bindings if bindings is not None else OAC_RULE_BINDINGS
    present_rules = {str(name) for name in rules if str(name).strip()}
    categories_out: list[dict] = []
    covered = 0
    gaps = 0
    required_count = 0
    present_count = 0
    for cat in OAC_OS_CATEGORIES:
        bound = list(table.get(cat["id"]) or [])
        if not bound:
            categories_out.append(
                {
                    "id": cat["id"],
                    "clause": cat["clause"],
                    "title": cat["title"],
                    "orders": cat["orders"],
                    "status": "not_bound",
                    "event_ids": [],
                    "present_event_ids": [],
                    "missing_event_ids": [],
                    "notes": "Привязка к событию ещё не задана.",
                }
            )
            continue
        hit = [name for name in bound if name in present_rules]
        missing = [name for name in bound if name not in present_rules]
        status = "covered" if hit and not missing else "gap"
        if status == "covered":
            covered += 1
        else:
            gaps += 1
        required_count += len(bound)
        present_count += len(hit)
        categories_out.append(
            {
                "id": cat["id"],
                "clause": cat["clause"],
                "title": cat["title"],
                "orders": cat["orders"],
                "status": status,
                "event_ids": list(bound),
                "present_event_ids": hit,
                "missing_event_ids": missing,
                "notes": cat.get("notes") or "",
            }
        )
    score = round(100.0 * present_count / required_count, 2) if required_count else None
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
        "detected_count": len(present_rules),
        "categories": categories_out,
        "sources": OAC_SOURCES,
        "rule_mode": True,
    }


def _rules_from_run(run: AnalysisRun | None) -> tuple[bool, list[str]]:
    if run is None or run.snapshot is None:
        return False, []
    detected = run.snapshot.detected or []
    names: list[str] = []
    rule_mode = False
    for item in detected:
        if not isinstance(item, dict):
            continue
        if "rule_name" not in item and not item.get("rule_mode"):
            continue
        rule_mode = True
        name = str(item.get("rule_name") or "").strip()
        if name:
            names.append(name)
    return rule_mode, names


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


def evaluate_run(
    run: AnalysisRun,
    bindings: dict[str, list[str]] | None = None,
    platform: str | None = None,
) -> dict:
    role = _host_oac_role(run.host)
    host_platform = _normalize_platform(platform or getattr(run.host, "platform", None) or "linux")
    if host_platform == "windows":
        result = evaluate_detected(_detected_from_run(run), role=role, platform="windows")
    else:
        rule_mode, rules = _rules_from_run(run)
        if rule_mode:
            result = evaluate_rules(rules, role=role, bindings=bindings)
        else:
            # Linux without rule snapshot — do not fall back to empty Windows IDs.
            result = evaluate_rules([], role=role, bindings=bindings)
    result["host_id"] = run.host_id
    result["hostname"] = run.host.hostname if run.host else None
    result["run_id"] = run.id
    result["version_number"] = run.version_number
    result["platform"] = host_platform
    return result


def evaluate_org(db: Session, organization_id: str, platform: str = "linux") -> dict:
    platform = _normalize_platform(platform)
    labels = role_labels(platform)
    categories = _categories_for(platform)
    hosts = list(
        db.scalars(
            select(Host)
            .where(Host.organization_id == organization_id, Host.platform == platform)
            .options(
                selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
                selectinload(Host.runs).selectinload(AnalysisRun.snapshot),
                selectinload(Host.runs).selectinload(AnalysisRun.host),
            )
            .order_by(Host.hostname)
        ).all()
    )
    bindings = get_rule_bindings(db) if platform == "linux" else None
    host_rows: list[dict] = []
    for host in hosts:
        latest = sorted(host.runs, key=lambda run: run.version_number, reverse=True)
        run = latest[0] if latest else None
        role = _host_oac_role(host)
        required_for_role = _required_event_ids(role, platform=platform) if platform == "windows" else []
        if run is None:
            if platform == "windows":
                gap_count = len(categories)
                missing = len(required_for_role)
            else:
                bound_cats = [c for c in categories if (bindings or {}).get(c["id"])]
                gap_count = len(bound_cats)
                missing = sum(len((bindings or {}).get(c["id"]) or []) for c in bound_cats)
            host_rows.append(
                {
                    "host_id": host.id,
                    "hostname": host.hostname,
                    "oac_role": role,
                    "oac_role_label": labels[role],
                    "run_id": None,
                    "version_number": None,
                    "score": None,
                    "covered_count": 0,
                    "gap_count": gap_count,
                    "present_event_count": 0,
                    "required_event_count": len(required_for_role) if platform == "windows" else missing,
                    "missing_event_count": missing if platform == "windows" else missing,
                    "status": "no_data",
                    "gap_categories": [c["id"] for c in categories],
                }
            )
            continue
        ev = evaluate_run(run, bindings, platform=platform)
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
    catalog = oac_catalog(platform)
    if platform == "windows":
        message = "Оценка только по уже загруженным Windows Event ID. Таблицы БД и baseline не изменяются."
    else:
        message = "Оценка по привязанным правилам SIEM из уже загруженных анализов Linux-хостов. Таблицы БД и baseline не изменяются."
    return {
        "organization_id": organization_id,
        "scope": catalog["scope"],
        "platform": platform,
        "sources": OAC_SOURCES,
        "catalog": catalog,
        "host_count": len(host_rows),
        "analyzed_host_count": len(scored),
        "average_score": avg,
        "hosts_with_gaps": sum(1 for h in host_rows if h.get("score") is None or (h.get("missing_event_count") or 0) > 0),
        "hosts": host_rows,
        "read_only": True,
        "db_safe": True,
        "message": message,
    }
