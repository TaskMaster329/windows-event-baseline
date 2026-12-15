import json

import httpx
import pytest

from app.services.clickhouse import (
    _execute,
    _request_parts,
    build_events_sql,
    normalize_base_url,
    parse_event_rows,
    validate_bulk_source,
    validate_identifier,
)


def test_bulk_source_is_clickhouse_or_siem():
    assert validate_bulk_source("ClickHouse") == "clickhouse"
    assert validate_bulk_source("siem") == "siem"
    assert validate_bulk_source("") == "clickhouse"
    with pytest.raises(ValueError):
        validate_bulk_source("csv")


def test_identifier_and_url():
    assert validate_identifier("siem", label="База") == "siem"
    assert normalize_base_url("http://10.1.2.3:8123/") == "http://10.1.2.3:8123"
    with pytest.raises(ValueError):
        validate_identifier("siem.events", label="База")
    with pytest.raises(ValueError):
        normalize_base_url("http://user:secret@10.1.2.3:8123")
    with pytest.raises(ValueError):
        normalize_base_url("http://10.1.2.3:8123/extra")


def test_events_sql_uses_parameters():
    sql = build_events_sql("siem", "events")
    assert "FROM siem.events" in sql
    assert "{ip:String}" in sql
    assert "{days:UInt16}" in sql
    assert "parsinginfo_isparsed = 0" in sql
    assert "event_source_windows_event_channel" in sql
    assert "GROUP BY event_source_windows_event_event_id, event_source_windows_event_channel" in sql
    assert "LIMIT 10000" in sql
    assert "10.11.20.1" not in sql
    assert "FORMAT JSON" in sql


def test_request_keeps_secret_out_of_url_and_sql():
    cfg = {
        "base_url": "http://10.1.2.3:8123",
        "username": "reader",
        "password": "s3cret",
        "database": "siem",
        "table": "events",
        "verify_tls": False,
    }
    sql = build_events_sql("siem", "events")
    url, headers, body = _request_parts(cfg, sql, {"ip": "10.11.20.1", "days": "7"})
    assert "param_ip=10.11.20.1" in url
    assert "param_days=7" in url
    assert "readonly=1" in url
    assert "s3cret" not in url
    assert "s3cret" not in body
    assert "10.11.20.1" not in body
    assert headers["X-ClickHouse-Key"] == "s3cret"
    assert headers["X-ClickHouse-User"] == "reader"


def test_parse_event_rows_and_empty():
    payload = {
        "data": [
            {
                "event_source_windows_event_event_id": 4624,
                "event_source_windows_event_channel": "Security",
                "total": "15",
                "parsed": "10",
                "not_parsed": "5",
            },
            {
                "event_source_windows_event_event_id": 4624,
                "event_source_windows_event_channel": "System",
                "total": 2,
                "parsed": 2,
                "not_parsed": 0,
            },
            {
                "event_source_windows_event_event_id": 1,
                "event_source_windows_event_channel": "System",
                "total": 3,
                "parsed": 3,
                "not_parsed": 0,
            },
        ]
    }
    assert parse_event_rows(payload) == [
        {
            "event_id": 4624,
            "channel": "Security",
            "total": 15,
            "parsed": 10,
            "not_parsed": 5,
            "normalized": False,
        },
        {
            "event_id": 4624,
            "channel": "System",
            "total": 2,
            "parsed": 2,
            "not_parsed": 0,
            "normalized": True,
        },
        {
            "event_id": 1,
            "channel": "System",
            "total": 3,
            "parsed": 3,
            "not_parsed": 0,
            "normalized": True,
        },
    ]
    assert parse_event_rows({"data": []}) == []
    assert parse_event_rows({"meta": [], "rows": 0}) == []


class _Response:
    def __init__(self, payload: dict):
        self.status_code = 200
        self.headers = {"content-type": "application/json"}
        self.text = json.dumps(payload)

    def json(self):
        return json.loads(self.text)


class _Client:
    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, url, headers, content):
        _Client.last = (url, headers, content)
        return _Response({"data": [{"event_source_windows_event_event_id": 4688, "total": 4}]})


class _RecordingClient:
    calls: list[tuple[str, bytes]] = []

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, url, headers, content):
        _RecordingClient.calls.append((url, content))
        if content.startswith(b"SET "):
            response = _Response({})
            response.text = ""
            return response
        return _Response({"data": [{"event_source_windows_event_event_id": 4688, "total": 4}]})


def test_execute_sets_tenant_before_select(monkeypatch):
    monkeypatch.setattr(httpx, "Client", _RecordingClient)
    _RecordingClient.calls = []
    cfg = {
        "base_url": "http://10.1.2.3:8123",
        "username": "reader",
        "password": "",
        "database": "siem",
        "table": "events",
        "verify_tls": False,
        "tenant_id": "tenant-42",
    }
    _execute(cfg, "SELECT 1 FORMAT JSON", {"ip": "10.11.20.1"}, timeout_sec=5)
    assert len(_RecordingClient.calls) == 2
    set_url, set_body = _RecordingClient.calls[0]
    select_url, select_body = _RecordingClient.calls[1]
    assert set_body.startswith(b"SET SL_tenant_id")
    assert b"tenant-42" not in set_body
    assert "param_tenant=tenant-42" in set_url
    assert "session_id=" in set_url
    assert "readonly=2" in set_url
    assert b"SELECT 1" in select_body
    assert "session_id=" in select_url
    assert set_url.split("session_id=")[1].split("&")[0] == select_url.split("session_id=")[1].split("&")[0]


def test_execute_posts_bound_query(monkeypatch):
    monkeypatch.setattr(httpx, "Client", _Client)
    cfg = {
        "base_url": "https://ch.local:8443",
        "username": "reader",
        "password": "",
        "database": "siem",
        "table": "events",
        "verify_tls": False,
    }
    parsed = _execute(cfg, build_events_sql("siem", "events"), {"ip": "10.11.20.1", "days": "7"}, timeout_sec=5)
    assert parsed["data"][0]["event_source_windows_event_event_id"] == 4688
    url, headers, content = _Client.last
    assert "X-ClickHouse-Key" not in headers
    assert b"10.11.20.1" not in content
    assert "param_ip=10.11.20.1" in url
