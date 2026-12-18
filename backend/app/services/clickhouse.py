"""Direct ClickHouse HTTP source for Linux SIEM correlation-rule discovery.

The SQL text is fixed. Callers only supply a validated host IP and a day window;
database and table names come from settings and must be plain identifiers.
"""

from __future__ import annotations

import csv
import io
import logging
import re
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ApplicationSetting
from app.services.siem import validate_days, validate_host_ip

logger = logging.getLogger("leba.clickhouse")

CLICKHOUSE_SETTING_KEY = "clickhouse"
EVENT_ID_FIELD = "event_source_windows_event_event_id"
RULE_NAME_FIELD = "log_source_siem_fields_siem_correlation_info_rule_name"
CHANNEL_FIELD = "event_source_windows_event_channel"
TENANT_SETTING = "SL_tenant_id"
DEFAULT_DATABASE = "siem"
DEFAULT_TABLE = "events"
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

_LAST_DEBUG: dict[str, Any] = {}


def validate_bulk_source(value: str) -> str:
    raw = (value or "").strip().lower()
    if raw in ("", "clickhouse"):
        return "clickhouse"
    if raw == "siem":
        return "siem"
    raise ValueError("Источник событий: clickhouse или siem.")


def validate_tenant_id(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if len(raw) > 128 or any(ord(char) < 32 or char in "';\\\"`" for char in raw):
        raise ValueError("Tenant ID: до 128 символов, без кавычек, точки с запятой и перевода строки.")
    return raw


def tenant_set_sql() -> str:
    return f"SET {TENANT_SETTING} = {{tenant:String}}"


def validate_identifier(value: str, *, label: str) -> str:
    name = (value or "").strip()
    if not _IDENT_RE.match(name):
        raise ValueError(f"{label} должно быть идентификатором ClickHouse (буквы, цифры, _).")
    return name


def normalize_base_url(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL ClickHouse должен начинаться с http:// или https://.")
    if parts.username or parts.password:
        raise ValueError("Логин и пароль ClickHouse задаются отдельными полями, не в URL.")
    if parts.path not in ("", "/"):
        raise ValueError("URL ClickHouse — адрес HTTP-интерфейса (порт 8123), без пути.")
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return f"{parts.scheme}://{netloc}"


def _sql_string(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def build_windows_events_sql(database: str, table: str) -> str:
    """Windows Event ID + channel counts for WEBA mode."""
    db_name = validate_identifier(database, label="База")
    table_name = validate_identifier(table, label="Таблица")
    return (
        "SELECT\n"
        f"    {EVENT_ID_FIELD},\n"
        f"    {CHANNEL_FIELD},\n"
        "    count() AS total,\n"
        "    countIf(parsinginfo_isparsed = 1) AS parsed,\n"
        "    countIf(parsinginfo_isparsed = 0) AS not_parsed\n"
        f"FROM {db_name}.{table_name}\n"
        "WHERE eventsource_ipv4 = {ip:String}\n"
        "  AND receive_timestamp >= now() - INTERVAL {days:UInt16} DAY\n"
        f"GROUP BY {EVENT_ID_FIELD}, {CHANNEL_FIELD}\n"
        "ORDER BY total DESC\n"
        "LIMIT 10000\n"
        "FORMAT JSON"
    )


def build_events_sql(database: str, table: str, rule_names: list[str] | None = None) -> str:
    """Count bound correlation rules for one host (LEBA / Linux mode)."""
    from app.services.oac_compliance import bound_rule_names

    db_name = validate_identifier(database, label="База")
    table_name = validate_identifier(table, label="Таблица")
    names = list(bound_rule_names() if rule_names is None else rule_names)
    if not names:
        rule_filter = "0"
    else:
        rule_filter = f"{RULE_NAME_FIELD} IN ({', '.join(_sql_string(name) for name in names)})"
    return (
        "SELECT\n"
        f"    {RULE_NAME_FIELD} AS rule_name,\n"
        "    count() AS total\n"
        f"FROM {db_name}.{table_name}\n"
        "WHERE eventsource_ipv4 = {ip:String}\n"
        "  AND receive_timestamp >= now() - INTERVAL {days:UInt16} DAY\n"
        f"  AND {rule_filter}\n"
        "GROUP BY rule_name\n"
        "ORDER BY total DESC\n"
        "LIMIT 10000\n"
        "FORMAT JSON"
    )


def build_rule_catalog_sql(database: str, table: str) -> str:
    """Distinct correlation rule names for one host. Used by the temporary mapping page."""
    db_name = validate_identifier(database, label="База")
    table_name = validate_identifier(table, label="Таблица")
    return (
        "SELECT\n"
        f"    {RULE_NAME_FIELD} AS rule_name,\n"
        "    count() AS total\n"
        f"FROM {db_name}.{table_name}\n"
        "WHERE eventsource_ipv4 = {ip:String}\n"
        "  AND receive_timestamp >= now() - INTERVAL {days:UInt16} DAY\n"
        f"  AND {RULE_NAME_FIELD} != ''\n"
        "GROUP BY rule_name\n"
        "ORDER BY total DESC\n"
        "LIMIT 500\n"
        "FORMAT JSON"
    )


def default_clickhouse_config() -> dict[str, Any]:
    settings = get_settings()
    return {
        "base_url": normalize_base_url(getattr(settings, "clickhouse_url", None) or ""),
        "username": getattr(settings, "clickhouse_user", None) or "",
        "password": getattr(settings, "clickhouse_password", None) or "",
        "database": getattr(settings, "clickhouse_database", None) or DEFAULT_DATABASE,
        "table": getattr(settings, "clickhouse_table", None) or DEFAULT_TABLE,
        "verify_tls": bool(getattr(settings, "clickhouse_verify_tls", False)),
        "default_days": int(getattr(settings, "clickhouse_default_days", 7) or 7),
        "tenant_id": validate_tenant_id(getattr(settings, "clickhouse_tenant_id", None) or ""),
        "bulk_source": "clickhouse",
        "configured": False,
    }


def get_clickhouse_config(db: Session) -> dict[str, Any]:
    row = db.get(ApplicationSetting, CLICKHOUSE_SETTING_KEY)
    cfg = default_clickhouse_config()
    if row and isinstance(row.value, dict):
        stored = row.value
        if stored.get("base_url") is not None:
            cfg["base_url"] = normalize_base_url(str(stored.get("base_url") or ""))
        for key in ("username", "password"):
            if stored.get(key) is not None:
                cfg[key] = str(stored.get(key) or "")
        if stored.get("database"):
            cfg["database"] = validate_identifier(str(stored["database"]), label="База")
        if stored.get("table"):
            cfg["table"] = validate_identifier(str(stored["table"]), label="Таблица")
        if "verify_tls" in stored:
            cfg["verify_tls"] = bool(stored.get("verify_tls"))
        if stored.get("default_days") is not None:
            try:
                cfg["default_days"] = validate_days(stored["default_days"])
            except ValueError:
                pass
        if "tenant_id" in stored and stored.get("tenant_id") is not None:
            cfg["tenant_id"] = validate_tenant_id(str(stored.get("tenant_id") or ""))
        if stored.get("bulk_source") is not None:
            try:
                cfg["bulk_source"] = validate_bulk_source(str(stored.get("bulk_source") or ""))
            except ValueError:
                cfg["bulk_source"] = "clickhouse"
    cfg["database"] = validate_identifier(str(cfg.get("database") or DEFAULT_DATABASE), label="База")
    cfg["table"] = validate_identifier(str(cfg.get("table") or DEFAULT_TABLE), label="Таблица")
    cfg["configured"] = bool(cfg["base_url"] and str(cfg["username"]).strip())
    cfg["password_set"] = bool(cfg["password"])
    return cfg


def public_clickhouse_config(db: Session) -> dict[str, Any]:
    cfg = get_clickhouse_config(db)
    return {
        "base_url": cfg["base_url"],
        "username": cfg["username"],
        "database": cfg["database"],
        "table": cfg["table"],
        "verify_tls": cfg["verify_tls"],
        "default_days": cfg["default_days"],
        "tenant_id": cfg.get("tenant_id") or "",
        "bulk_source": cfg.get("bulk_source") or "clickhouse",
        "configured": cfg["configured"],
        "password_set": cfg["password_set"],
    }


def save_clickhouse_config(
    db: Session,
    *,
    base_url: str | None = None,
    username: str | None = None,
    password: str | None = None,
    database: str | None = None,
    table: str | None = None,
    verify_tls: bool | None = None,
    default_days: int | None = None,
    tenant_id: str | None = None,
    bulk_source: str | None = None,
) -> dict[str, Any]:
    current = get_clickhouse_config(db)
    if base_url is not None:
        current["base_url"] = normalize_base_url(base_url)
    if username is not None:
        current["username"] = username.strip()
    if password is not None:
        current["password"] = password
    if database is not None:
        current["database"] = validate_identifier(database or DEFAULT_DATABASE, label="База")
    if table is not None:
        current["table"] = validate_identifier(table or DEFAULT_TABLE, label="Таблица")
    if verify_tls is not None:
        current["verify_tls"] = bool(verify_tls)
    if default_days is not None:
        current["default_days"] = validate_days(default_days)
    if tenant_id is not None:
        current["tenant_id"] = validate_tenant_id(tenant_id)
    if bulk_source is not None:
        current["bulk_source"] = validate_bulk_source(bulk_source)

    payload = {
        "base_url": current["base_url"],
        "username": current["username"],
        "password": current["password"],
        "database": current["database"],
        "table": current["table"],
        "verify_tls": current["verify_tls"],
        "default_days": current["default_days"],
        "tenant_id": current.get("tenant_id") or "",
        "bulk_source": current.get("bulk_source") or "clickhouse",
    }
    row = db.get(ApplicationSetting, CLICKHOUSE_SETTING_KEY)
    if row is None:
        row = ApplicationSetting(key=CLICKHOUSE_SETTING_KEY, value=payload)
        db.add(row)
    else:
        row.value = payload
    db.commit()
    return public_clickhouse_config(db)


def parse_event_rows(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise ValueError("Неожиданный ответ ClickHouse: ожидался JSON-объект.")
    rows = payload.get("data")
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise ValueError("Неожиданный ответ ClickHouse: поле data не является массивом.")
    events: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        raw_id = row.get(EVENT_ID_FIELD)
        if raw_id is None:
            continue
        try:
            event_id = int(raw_id)
            total = int(row.get("total") or 0)
            parsed = int(row.get("parsed") or 0)
            not_parsed = int(row.get("not_parsed") or 0)
        except (TypeError, ValueError):
            continue
        channel = str(row.get(CHANNEL_FIELD) or "").strip()
        key = (event_id, channel)
        if key in seen:
            continue
        seen.add(key)
        # parsinginfo_isparsed = 0 means the event was not normalized.
        # The same Event ID can exist in more than one channel.
        events.append(
            {
                "event_id": event_id,
                "channel": channel,
                "total": total,
                "parsed": parsed,
                "not_parsed": not_parsed,
                "normalized": not_parsed == 0,
            }
        )
    return events


def parse_rule_rows(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise ValueError("Неожиданный ответ ClickHouse: ожидался JSON-объект.")
    rows = payload.get("data")
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise ValueError("Неожиданный ответ ClickHouse: поле data не является массивом.")
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("rule_name") or "").strip()
        if not name or name in seen:
            continue
        try:
            total = int(row.get("total") or 0)
        except (TypeError, ValueError):
            continue
        seen.add(name)
        rules.append({"rule_name": name, "total": total})
    return rules


def events_to_csv_bytes(events: list[dict[str, Any]]) -> bytes:
    """CSV the analyzer already understands: Event ID plus channel, one row per pair."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([EVENT_ID_FIELD, CHANNEL_FIELD])
    for item in events:
        writer.writerow([int(item["event_id"]), str(item.get("channel") or "")])
    return buf.getvalue().encode("utf-8")


def last_clickhouse_debug() -> dict[str, Any]:
    return dict(_LAST_DEBUG)


def _set_debug(payload: dict[str, Any]) -> None:
    global _LAST_DEBUG
    _LAST_DEBUG = payload
    logger.warning("ClickHouse debug: %s", payload)


def _request_parts(
    cfg: dict[str, Any],
    sql: str,
    params: dict[str, str],
    *,
    tenant: str = "",
    max_execution_time: int = 60,
) -> tuple[str, dict[str, str], str]:
    query = {
        "database": cfg["database"],
        # Keep server kill-switch aligned with the HTTP client read timeout.
        "max_execution_time": str(max(15, int(max_execution_time))),
        "max_result_rows": "10000",
        "result_overflow_mode": "throw",
        "wait_end_of_query": "1",
        **{f"param_{key}": value for key, value in params.items()},
    }
    # Tenant via URL setting — one request, no session_id / SET round-trip
    # (two-step HTTP sessions were getting Errno 104 from CH/proxies).
    if tenant:
        query[TENANT_SETTING] = tenant
        query["readonly"] = "2"
    else:
        query["readonly"] = "1"
    url = f"{cfg['base_url']}/?{urlencode(query)}"
    headers = {
        "X-ClickHouse-User": cfg["username"],
        "Accept": "application/json",
        # Avoid keep-alive reuse against CH proxies that reset half-open sessions.
        "Connection": "close",
    }
    if cfg.get("password"):
        headers["X-ClickHouse-Key"] = cfg["password"]
    return url, headers, sql


def _is_retryable_http_error(exc: BaseException) -> bool:
    if isinstance(
        exc,
        (
            httpx.ConnectError,
            httpx.ConnectTimeout,
            httpx.ReadError,
            httpx.ReadTimeout,
            httpx.RemoteProtocolError,
            httpx.WriteError,
            httpx.WriteTimeout,
        ),
    ):
        return True
    msg = str(exc).lower()
    return "connection reset" in msg or "errno 104" in msg or "broken pipe" in msg


def _execute(cfg: dict[str, Any], sql: str, params: dict[str, str], *, timeout_sec: float) -> dict[str, Any]:
    tenant = validate_tenant_id(str(cfg.get("tenant_id") or ""))
    exec_time = max(30, int(timeout_sec))
    debug_base = {
        "method": "POST",
        "database": cfg["database"],
        "table": cfg.get("table"),
        "verify_tls": cfg["verify_tls"],
        "username": cfg["username"],
        "query": sql,
        "params": dict(params),
        "tenant_set": bool(tenant),
        "preamble": tenant_set_sql() if tenant else "",
        "tenant_via": "url_setting" if tenant else "",
        "single_request": True,
    }

    def fail(url: str, message: str, **extra: Any) -> None:
        debug = {**debug_base, "url": url, "error": "connection", **extra}
        _set_debug(debug)
        raise ValueError(message)

    url, headers, body = _request_parts(
        cfg,
        sql,
        params,
        tenant=tenant,
        max_execution_time=exec_time,
    )
    timeout = httpx.Timeout(timeout_sec, connect=min(15.0, timeout_sec), pool=min(15.0, timeout_sec))
    last_exc: BaseException | None = None
    response: httpx.Response | None = None
    attempts = 3
    for attempt in range(1, attempts + 1):
        try:
            with httpx.Client(verify=cfg["verify_tls"], timeout=timeout) as client:
                response = client.post(url, headers=headers, content=body.encode("utf-8"))
            last_exc = None
            break
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt < attempts and _is_retryable_http_error(exc):
                logger.warning(
                    "ClickHouse attempt %s/%s failed (%s); retrying",
                    attempt,
                    attempts,
                    exc,
                )
                continue
            fail(
                url,
                f"Ошибка соединения с ClickHouse: {exc}",
                exception=str(exc),
                attempts=attempt,
            )
    if response is None:
        fail(
            url,
            f"Ошибка соединения с ClickHouse: {last_exc}",
            exception=str(last_exc or "no response"),
        )

    text = response.text or ""
    debug = {
        **debug_base,
        "url": url,
        "status_code": response.status_code,
        "response_content_type": response.headers.get("content-type"),
        "response_body_preview": text[:2000],
    }
    _set_debug(debug)
    if response.status_code >= 400:
        raise ValueError(f"ClickHouse HTTP {response.status_code}: {text[:500]}")
    try:
        parsed = response.json()
    except Exception as exc:
        raise ValueError(f"ClickHouse вернул не-JSON ответ: {text[:300]}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Неожиданный ответ ClickHouse: ожидался JSON-объект.")
    return parsed


def test_connection(db: Session, *, timeout_sec: float = 15.0) -> dict[str, Any]:
    cfg = get_clickhouse_config(db)
    if not cfg["configured"]:
        raise ValueError("ClickHouse не настроен: укажите URL и пользователя.")
    body = _execute(cfg, "SELECT version() AS version FORMAT JSON", {}, timeout_sec=timeout_sec)
    version = ""
    rows = body.get("data") or []
    if isinstance(rows, list) and rows and isinstance(rows[0], dict):
        version = str(rows[0].get("version") or "")
    return {"ok": True, "version": version, "base_url": cfg["base_url"]}


def fetch_windows_event_counts(
    db: Session,
    *,
    host_ip: str,
    days: int,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    """WEBA path: distinct Windows Event IDs for one host."""
    cfg = get_clickhouse_config(db)
    if not cfg["configured"]:
        raise ValueError("ClickHouse не настроен: укажите URL и пользователя в настройках.")
    ip = validate_host_ip(host_ip)
    window = validate_days(days)
    sql = build_windows_events_sql(cfg["database"], cfg["table"])
    body = _execute(cfg, sql, {"ip": ip, "days": str(window)}, timeout_sec=timeout_sec)
    events = parse_event_rows(body)
    return {
        "host_ip": ip,
        "days": window,
        "query": sql,
        "preamble": tenant_set_sql() if cfg.get("tenant_id") else "",
        "params": {"ip": ip, "days": window},
        "events": events,
        "event_ids": [item["event_id"] for item in events],
        "rule_names": [],
        "count": len(events),
        "debug": {
            "url": cfg["base_url"],
            "database": cfg["database"],
            "table": cfg["table"],
            "verify_tls": cfg["verify_tls"],
        },
    }


def fetch_event_counts(
    db: Session,
    *,
    host_ip: str,
    days: int,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    """LEBA path: bound SIEM correlation rules for one host."""
    cfg = get_clickhouse_config(db)
    if not cfg["configured"]:
        raise ValueError("ClickHouse не настроен: укажите URL и пользователя в настройках.")
    from app.services.oac_compliance import bound_rule_names_from, get_rule_bindings

    ip = validate_host_ip(host_ip)
    window = validate_days(days)
    sql = build_events_sql(cfg["database"], cfg["table"], bound_rule_names_from(get_rule_bindings(db)))
    body = _execute(
        cfg,
        sql,
        {"ip": ip, "days": str(window)},
        timeout_sec=timeout_sec,
    )
    rules = parse_rule_rows(body)
    return {
        "host_ip": ip,
        "days": window,
        "query": sql,
        "preamble": tenant_set_sql() if cfg.get("tenant_id") else "",
        "params": {"ip": ip, "days": window},
        "rules": rules,
        "rule_names": [item["rule_name"] for item in rules],
        "events": rules,
        "event_ids": [],
        "count": len(rules),
        "debug": {
            "url": cfg["base_url"],
            "database": cfg["database"],
            "table": cfg["table"],
            "verify_tls": cfg["verify_tls"],
        },
    }


def fetch_rule_catalog(
    db: Session,
    *,
    host_ip: str,
    days: int,
    timeout_sec: float = 60.0,
) -> dict[str, Any]:
    cfg = get_clickhouse_config(db)
    if not cfg["configured"]:
        raise ValueError("ClickHouse не настроен: укажите URL и пользователя в настройках.")
    ip = validate_host_ip(host_ip)
    window = validate_days(days)
    sql = build_rule_catalog_sql(cfg["database"], cfg["table"])
    body = _execute(cfg, sql, {"ip": ip, "days": str(window)}, timeout_sec=timeout_sec)
    rules = parse_rule_rows(body)
    return {"host_ip": ip, "days": window, "rules": rules, "count": len(rules)}
