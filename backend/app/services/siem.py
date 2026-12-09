"""SIEM ClickHouse-KQL client for Windows Event ID discovery.

User-supplied fields:
  - base_url / token  → application settings (or env defaults)
  - host_ip           → per host (HOST_IP in the KQL filter)
  - days              → ago({days}d), integer days only
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ApplicationSetting

SIEM_SETTING_KEY = "siem"
DEFAULT_EVENTS_PATH = "/api/v1/clickhouse-kql/events"
EVENT_ID_FIELD = "event_source_windows_event_event_id"

_IP_RE = re.compile(
    r"^(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"  # rough IPv4; validated via ipaddress
    r"|"
    r"[0-9a-fA-F:]+"  # rough IPv6
    r")$"
)


def validate_host_ip(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        raise ValueError("HOST_IP обязателен (IPv4/IPv6 хоста в SIEM).")
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise ValueError(f"Некорректный HOST_IP: {raw}") from exc


def validate_days(days: int | str) -> int:
    try:
        value = int(days)
    except (TypeError, ValueError) as exc:
        raise ValueError("Количество дней должно быть целым числом.") from exc
    if value < 1 or value > 3650:
        raise ValueError("Количество дней: от 1 до 3650.")
    return value


def build_events_query(host_ip: str, days: int) -> str:
    ip = validate_host_ip(host_ip)
    window = validate_days(days)
    # Single quotes in KQL string; IP itself cannot contain quotes after validation.
    return (
        "events"
        f" | where eventsource_ipv4 == '{ip}'"
        f" | where receive_timestamp > ago({window}d)"
        f" | summarize by {EVENT_ID_FIELD}"
    )


def default_siem_config() -> dict[str, Any]:
    settings = get_settings()
    return {
        "base_url": (getattr(settings, "siem_base_url", None) or "").rstrip("/"),
        "token": getattr(settings, "siem_token", None) or "",
        "verify_tls": bool(getattr(settings, "siem_verify_tls", False)),
        "default_days": int(getattr(settings, "siem_default_days", 1) or 1),
        "events_path": DEFAULT_EVENTS_PATH,
        "configured": False,
    }


def get_siem_config(db: Session) -> dict[str, Any]:
    row = db.get(ApplicationSetting, SIEM_SETTING_KEY)
    cfg = default_siem_config()
    if row and isinstance(row.value, dict):
        for key in ("base_url", "token", "events_path"):
            if row.value.get(key) is not None:
                cfg[key] = str(row.value.get(key) or "").strip()
        if "verify_tls" in row.value:
            cfg["verify_tls"] = bool(row.value.get("verify_tls"))
        if row.value.get("default_days") is not None:
            try:
                cfg["default_days"] = validate_days(row.value["default_days"])
            except ValueError:
                pass
    cfg["base_url"] = str(cfg.get("base_url") or "").rstrip("/")
    cfg["events_path"] = str(cfg.get("events_path") or DEFAULT_EVENTS_PATH)
    if not cfg["events_path"].startswith("/"):
        cfg["events_path"] = "/" + cfg["events_path"]
    cfg["configured"] = bool(cfg["base_url"] and cfg["token"])
    cfg["token_set"] = bool(cfg["token"])
    return cfg


def public_siem_config(db: Session) -> dict[str, Any]:
    cfg = get_siem_config(db)
    return {
        "base_url": cfg["base_url"],
        "events_path": cfg["events_path"],
        "verify_tls": cfg["verify_tls"],
        "default_days": cfg["default_days"],
        "configured": cfg["configured"],
        "token_set": cfg["token_set"],
        # Never return the raw token to the UI list endpoints.
        "user_fields": [
            {"id": "base_url", "label": "SIEM URL", "scope": "settings", "example": "https://siem.tech:8082"},
            {"id": "token", "label": "Bearer TOKEN_ID", "scope": "settings", "secret": True},
            {"id": "host_ip", "label": "HOST_IP", "scope": "host", "example": "10.0.0.15"},
            {"id": "days", "label": "Дни (ago Nd)", "scope": "query", "example": "1"},
        ],
    }


def save_siem_config(db: Session, *, base_url: str | None = None, token: str | None = None,
                     verify_tls: bool | None = None, default_days: int | None = None,
                     events_path: str | None = None) -> dict[str, Any]:
    current = get_siem_config(db)
    if base_url is not None:
        current["base_url"] = base_url.strip().rstrip("/")
    if token is not None:
        # Empty string means "leave unchanged" only if token already set and caller sent blank
        # intentionally clearing: allow explicit clear with token="" when key present.
        current["token"] = token.strip()
    if verify_tls is not None:
        current["verify_tls"] = bool(verify_tls)
    if default_days is not None:
        current["default_days"] = validate_days(default_days)
    if events_path is not None:
        path = events_path.strip() or DEFAULT_EVENTS_PATH
        if not path.startswith("/"):
            path = "/" + path
        current["events_path"] = path

    payload = {
        "base_url": current["base_url"],
        "token": current["token"],
        "verify_tls": current["verify_tls"],
        "default_days": current["default_days"],
        "events_path": current["events_path"],
    }
    row = db.get(ApplicationSetting, SIEM_SETTING_KEY)
    if row is None:
        row = ApplicationSetting(key=SIEM_SETTING_KEY, value=payload)
        db.add(row)
    else:
        row.value = payload
    db.commit()
    return public_siem_config(db)


def parse_event_ids(payload: Any) -> list[int]:
    if not isinstance(payload, dict):
        raise ValueError("Неожиданный ответ SIEM: ожидался JSON-объект.")
    rows = payload.get("data")
    if not isinstance(rows, list):
        raise ValueError("Неожиданный ответ SIEM: нет массива data.")
    ids: set[int] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        raw = row.get(EVENT_ID_FIELD)
        if raw is None:
            continue
        try:
            ids.add(int(raw))
        except (TypeError, ValueError):
            continue
    return sorted(ids)


def fetch_event_ids(
    db: Session,
    *,
    host_ip: str,
    days: int,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    cfg = get_siem_config(db)
    if not cfg["configured"]:
        raise ValueError("SIEM не настроен: укажите URL и Bearer token в настройках.")
    ip = validate_host_ip(host_ip)
    window = validate_days(days)
    query = build_events_query(ip, window)
    url = f"{cfg['base_url']}{cfg['events_path']}"
    headers = {
        "Authorization": f"Bearer {cfg['token']}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    try:
        with httpx.Client(verify=cfg["verify_tls"], timeout=timeout_sec) as client:
            response = client.post(url, headers=headers, json={"query": query})
    except httpx.HTTPError as exc:
        raise ValueError(f"Ошибка соединения с SIEM: {exc}") from exc

    if response.status_code >= 400:
        detail = response.text[:500]
        raise ValueError(f"SIEM HTTP {response.status_code}: {detail}")

    try:
        body = response.json()
    except Exception as exc:
        raise ValueError("SIEM вернул не-JSON ответ.") from exc

    event_ids = parse_event_ids(body)
    return {
        "host_ip": ip,
        "days": window,
        "ago": f"{window}d",
        "query": query,
        "event_ids": event_ids,
        "count": len(event_ids),
        "message": body.get("message") if isinstance(body, dict) else "",
    }


def event_ids_to_csv_bytes(event_ids: list[int]) -> bytes:
    lines = [EVENT_ID_FIELD, *[str(int(eid)) for eid in event_ids]]
    return ("\n".join(lines) + "\n").encode("utf-8")
