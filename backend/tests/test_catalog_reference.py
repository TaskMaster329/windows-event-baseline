from app.seed_data import EVENTS


def _by_key():
    return {(item["event_id"], item["channel"], item["provider"]): item for item in EVENTS}


def test_reference_cards_do_not_become_requirements():
    items = _by_key()
    handle = items[(4658, "Security", "Microsoft-Windows-Security-Auditing")]
    assert handle["profiles"] == []
    assert "Дескриптор" in handle["description"]
    curated = items[(4624, "Security", "Microsoft-Windows-Security-Auditing")]
    assert "domain_controller" in curated["profiles"]
    assert curated["description"].startswith("Успешный вход")


def test_same_event_id_keeps_separate_channels():
    items = _by_key()
    assert items[(1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon")]["profiles"]
    system = items[(1, "System", "Microsoft-Windows-Kernel-General")]
    assert system["profiles"] == []
    assert "Sysmon" in system["description"]
    kaspersky = items[(4662, "Kaspersky Endpoint Security", "Kaspersky")]
    assert "каталога" in kaspersky["description"]
    assert items[(4662, "Security", "Microsoft-Windows-Security-Auditing")]["profiles"]


def test_catalog_covers_documented_security_ids_from_a_host_export():
    ids = {item["event_id"] for item in EVENTS if item["channel"] == "Security"}
    for event_id in (4658, 4690, 4703, 5379, 5156, 4799, 4946, 6416, 4800):
        assert event_id in ids
