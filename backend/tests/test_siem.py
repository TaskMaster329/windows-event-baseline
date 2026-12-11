import pytest

from app.services.siem import (
    build_events_query,
    event_ids_to_csv_bytes,
    parse_event_ids,
    validate_days,
    validate_host_ip,
)


def test_validate_host_ip_and_days():
    assert validate_host_ip("10.1.2.3") == "10.1.2.3"
    assert validate_days(7) == 7
    with pytest.raises(ValueError):
        validate_host_ip("not-an-ip")
    with pytest.raises(ValueError):
        validate_days(0)


def test_build_events_query():
    q = build_events_query("10.0.0.15", 3)
    assert "eventsource_ipv4 == '10.0.0.15'" in q
    assert "ago(3d)" in q
    assert "event_source_windows_event_event_id" in q


def test_parse_event_ids_sample_payload():
    payload = {
        "data": [
            {"event_source_windows_event_event_id": 4624},
            {"event_source_windows_event_event_id": 1},
            {"event_source_windows_event_event_id": 4624},
            {"ignored": True},
        ],
        "message": "",
        "meta": {"type": "aggregated"},
    }
    assert parse_event_ids(payload) == [1, 4624]


def test_parse_event_ids_empty_aggregated_omits_data():
    # Live SIEM: HTTP 200, meta.type=aggregated, no data key when nothing matched.
    payload = {
        "message": "",
        "meta": {
            "type": "aggregated",
            "columns": [{"name": "event_source_windows_event_event_id", "type": "UInt32"}],
            "dimensions": ["event_source_windows_event_event_id"],
        },
    }
    assert parse_event_ids(payload) == []
    assert parse_event_ids({"data": None, "message": "", "meta": {"type": "aggregated"}}) == []


def test_event_ids_to_csv_bytes_roundtrip_header():
    raw = event_ids_to_csv_bytes([4688, 22]).decode("utf-8")
    assert raw.splitlines()[0] == "event_source_windows_event_event_id"
    assert "4688" in raw
    assert "22" in raw
