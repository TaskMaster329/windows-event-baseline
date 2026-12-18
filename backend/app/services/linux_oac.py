"""One Linux OAC requirement code for every collected line.

auditd keys and journal/syslog text both pass through classify_line().
The result is always a requirement id from this catalog, never a raw syscall.
"""

from __future__ import annotations

import re

# id, Russian action from orders 130/98 §3.1, where the evidence comes from.
REQUIREMENTS: tuple[dict[str, str], ...] = (
    {"id": "oac_system_start", "title": "Запуск системы", "sensor": "journal"},
    {"id": "oac_system_stop", "title": "Остановка системы", "sensor": "audit"},
    {"id": "oac_process_start", "title": "Запуск процессов", "sensor": "audit"},
    {"id": "oac_process_stop", "title": "Остановка процессов", "sensor": "audit"},
    {"id": "oac_removable", "title": "Подключение съёмных носителей", "sensor": "journal"},
    {"id": "oac_peripheral", "title": "Подключение периферии", "sensor": "journal"},
    {"id": "oac_mount", "title": "Монтирование носителей", "sensor": "audit"},
    {"id": "oac_software", "title": "Установка и удаление ПО", "sensor": "audit"},
    {"id": "oac_component_change", "title": "Изменение компонентов ПО", "sensor": "audit"},
    {"id": "oac_auth_success", "title": "Успешная аутентификация", "sensor": "journal"},
    {"id": "oac_auth_failure", "title": "Неуспешная аутентификация", "sensor": "both"},
    {"id": "oac_auth_logout", "title": "Выход пользователя", "sensor": "journal"},
    {"id": "oac_privileged", "title": "Использование привилегированных учётных записей", "sensor": "audit"},
    {"id": "oac_account_create", "title": "Создание учётных записей", "sensor": "audit"},
    {"id": "oac_account_delete", "title": "Удаление учётных записей", "sensor": "audit"},
    {"id": "oac_account_modify", "title": "Модификация учётных записей", "sensor": "audit"},
    {"id": "oac_failed_action", "title": "Неудавшиеся или отменённые действия", "sensor": "audit"},
    {"id": "oac_scheduler", "title": "Изменение заданий планировщика", "sensor": "audit"},
    {"id": "oac_service_change", "title": "Установка и удаление служб", "sensor": "audit"},
    {"id": "oac_service_ctl", "title": "Перезапуск служб", "sensor": "audit"},
    {"id": "oac_service_failed", "title": "Ошибки запуска служб", "sensor": "journal"},
    {"id": "oac_config", "title": "Изменение системной конфигурации", "sensor": "audit"},
    {"id": "oac_network", "title": "Изменение сетевых настроек", "sensor": "audit"},
    {"id": "oac_firewall", "title": "Изменение межсетевого экрана", "sensor": "audit"},
    {"id": "oac_protection", "title": "Изменение средств защиты", "sensor": "audit"},
    {"id": "oac_dns", "title": "DNS-запросы", "sensor": "journal"},
)

REQUIREMENT_IDS = frozenset(item["id"] for item in REQUIREMENTS)

# wtmp/utmp watch: a session record was written. Success and logout are split from the text.
AUDIT_ALIASES = frozenset({"oac_auth_session"})

_AUDIT_KEY = re.compile(r"""key="?(oac_[a-z0-9_]+)"?""")

# First match wins. More specific lines stay above broader ones.
_JOURNAL: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("oac_service_failed", re.compile(r"Failed to start |Failed with result |Unit .+ entered failed state", re.I)),
    ("oac_system_start", re.compile(r"Startup finished in |Linux version \d", re.I)),
    ("oac_auth_failure", re.compile(r"Failed password|authentication failure|Failed publickey|Invalid user ", re.I)),
    ("oac_auth_logout", re.compile(r"session closed|Received disconnect|Disconnected from ", re.I)),
    ("oac_auth_success", re.compile(r"Accepted (?:password|publickey)|session opened for user ", re.I)),
    ("oac_removable", re.compile(r"usb-storage|Attached SCSI (?:removable )?disk|USB Mass Storage", re.I)),
    ("oac_peripheral", re.compile(r"New USB device found|new (?:full|high|super)-speed USB device", re.I)),
    ("oac_dns", re.compile(r"\bquery\[[A-Z]+\]|Sending query packet|question section:", re.I)),
    ("oac_system_stop", re.compile(r"\b(?:Shutting down|Reached target Shutdown|Powering off)\b", re.I)),
)


def classify_line(line: str) -> list[str]:
    """Return requirement ids found in one audit or journal line."""
    text = line or ""
    keys = [key for key in _AUDIT_KEY.findall(text) if key in REQUIREMENT_IDS or key in AUDIT_ALIASES]
    if keys:
        seen: set[str] = set()
        out: list[str] = []
        for key in keys:
            if key not in seen:
                seen.add(key)
                out.append(key)
        return out
    for requirement_id, pattern in _JOURNAL:
        if pattern.search(text):
            return [requirement_id]
    return []
