"""Shared constants and compliance rules."""

from __future__ import annotations

SEVERITY_WEIGHT = {
    "critical": 10,
    "high": 5,
    "medium": 2,
    "low": 1,
}
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("present", "missing", "unknown", "out_of_baseline", "not_applicable")

CATALOG_NOTICE = (
    "Каталог содержит события baseline и справочные описания задокументированных Event ID. "
    "Номер без канала не однозначен: один и тот же Event ID в другом канале — другое событие. "
    "Незадокументированные и произвольные номера приложений в каталог не подставляются."
)

ABSENCE_DISCLAIMER = (
    "Отсутствие Event ID в CSV означает, что идентификатор не встретился в выгрузке. "
    "Это не доказывает, что политика аудита Windows выключена: возможны фильтр агента, "
    "ротация журнала, другой канал или окно времени, в котором событие не возникало."
)


def compliance_status(score: float | None, critical_missing: int, high_missing: int) -> str:
    """High score must not hide a critical gap."""
    if score is None:
        return "no_data"
    if critical_missing > 0:
        return "critical_gap"
    if high_missing > 0 or score < 80:
        return "attention"
    if score < 95:
        return "partial"
    return "compliant"


def requirement_key(event_id: int, channel: str | None, provider: str | None) -> str:
    return f"{int(event_id)}|{(channel or '').strip().lower()}|{(provider or '').strip().lower()}"
