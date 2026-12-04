"""Recommendations are possible checks, not a claimed root cause."""

from __future__ import annotations

CATEGORIES = (
    "windows_configuration",
    "audit_policy",
    "event_log",
    "siem_agent",
    "sysmon",
    "infrastructure",
)

CATEGORY_LABELS = {
    "windows_configuration": "Windows Configuration",
    "audit_policy": "Audit Policy",
    "event_log": "Event Log",
    "siem_agent": "SIEM Agent",
    "sysmon": "Sysmon",
    "infrastructure": "Infrastructure",
}


def recommend(channel: str, provider: str, audit_recommendation: str, event_id: int) -> list[dict]:
    channel_l = (channel or "").lower()
    provider_l = (provider or "").lower()
    items: list[dict] = []
    if not channel:
        items.extend(
            [
                {
                    "category": "audit_policy",
                    "basis": "channel_unknown",
                    "text": "Проверить Advanced Audit Policy для этой категории. В CSV нет Channel, поэтому конкретная политика не выбиралась.",
                },
                {
                    "category": "event_log",
                    "basis": "channel_unknown",
                    "text": "Проверить, что нужный журнал включён, не переполнен и его размер и ротация позволяют сохранить события.",
                },
                {
                    "category": "siem_agent",
                    "basis": "channel_unknown",
                    "text": "Проверить фильтры и канал сбора SIEM-агента: событие могло отфильтровываться при пересылке.",
                },
                {
                    "category": "infrastructure",
                    "basis": "channel_unknown",
                    "text": "Проверить доставку событий до системы, из которой сделана CSV-выгрузка, и окно времени выгрузки.",
                },
            ]
        )
    elif "sysmon" in channel_l or "sysmon" in provider_l:
        items.extend(
            [
                {
                    "category": "sysmon",
                    "basis": "sysmon_channel",
                    "text": "Проверить, что служба Sysmon установлена и в конфигурации включён соответствующий тип события.",
                },
                {
                    "category": "event_log",
                    "basis": "sysmon_channel",
                    "text": "Проверить канал Microsoft-Windows-Sysmon/Operational: доступ, размер и ротацию.",
                },
                {
                    "category": "siem_agent",
                    "basis": "sysmon_channel",
                    "text": "Проверить, что агент читает канал Sysmon и не отбрасывает этот Event ID.",
                },
            ]
        )
    elif "powershell" in channel_l:
        items.extend(
            [
                {
                    "category": "windows_configuration",
                    "basis": "powershell_channel",
                    "text": "Проверить Script Block Logging, Module Logging и политику PowerShell (около GPO: Turn on PowerShell Script Block Logging / Module Logging).",
                },
                {
                    "category": "event_log",
                    "basis": "powershell_channel",
                    "text": "Проверить канал Microsoft-Windows-PowerShell/Operational и классический журнал Windows PowerShell.",
                },
                {
                    "category": "siem_agent",
                    "basis": "powershell_channel",
                    "text": "Проверить, что агент собирает операционный канал PowerShell, а не только Security.",
                },
            ]
        )
    elif channel_l == "security":
        items.append(
            {
                "category": "audit_policy",
                "basis": "security_channel",
                "text": audit_recommendation
                or "Проверить соответствующую категорию Advanced Audit Policy (auditpol /get /category:*).",
            }
        )
        items.append(
            {
                "category": "event_log",
                "basis": "security_channel",
                "text": "Проверить журнал Security: служба Event Log, размер, ротация и право чтения у агента.",
            }
        )
        items.append(
            {
                "category": "siem_agent",
                "basis": "security_channel",
                "text": "Проверить, что агент пересылает Security и не фильтрует этот Event ID.",
            }
        )
    elif channel_l == "system":
        items.extend(
            [
                {
                    "category": "event_log",
                    "basis": "system_channel",
                    "text": "Проверить журнал System и поставщика Service Control Manager или Event Log.",
                },
                {
                    "category": "siem_agent",
                    "basis": "system_channel",
                    "text": "Проверить сбор журнала System. Для Event ID 7045 и 104 это отдельный канал, не Security.",
                },
            ]
        )
    elif channel_l == "application":
        items.extend(
            [
                {
                    "category": "windows_configuration",
                    "basis": "application_channel",
                    "text": "Проверить, что источник приложения пишет в журнал Application (для SQL Server — уровень аудита входа).",
                },
                {
                    "category": "siem_agent",
                    "basis": "application_channel",
                    "text": "Проверить сбор журнала Application и фильтрацию по источнику.",
                },
            ]
        )
    else:
        items.append(
            {
                "category": "event_log",
                "basis": "other_channel",
                "text": f"Проверить наличие и сбор канала «{channel}».",
            }
        )
        items.append(
            {
                "category": "siem_agent",
                "basis": "other_channel",
                "text": "Проверить, что агент подписан на этот канал и Event ID не исключён фильтром.",
            }
        )
    if audit_recommendation and all(item["text"] != audit_recommendation for item in items):
        items.insert(
            0,
            {"category": "audit_policy", "basis": "baseline_text", "text": audit_recommendation},
        )
    items.append(
        {
            "category": "infrastructure",
            "basis": "not_a_root_cause",
            "text": (
                f"Event ID {event_id} отсутствует в выгрузке. Это направление проверки, а не установленная причина. "
                "Состояние Audit Policy по одному CSV не подтверждается."
            ),
        }
    )
    return items
