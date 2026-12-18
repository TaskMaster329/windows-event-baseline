from app.services.diffing import compare_snapshots


def test_compare_rule_mode_snapshots_does_not_require_event_id():
    previous = {
        "detected": [
            {"rule_mode": True},
            {"rule_name": "[98] Escalate privilege copy"},
            {"rule_name": "[Persistence] Cron modification copy"},
        ],
        "requirements": [],
        "baseline_versions": {},
    }
    current = {
        "detected": [
            {"rule_mode": True},
            {"rule_name": "[98] Escalate privilege copy"},
            {"rule_name": "[98] Installing uninstalling software copy"},
        ],
        "requirements": [],
        "baseline_versions": {},
    }
    diff = compare_snapshots(previous, current, 0.0, 50.0)
    assert diff["has_previous"] is True
    assert diff["score_delta"] == 50.0
    new_names = {item.get("rule_name") or item.get("name") for item in diff["new_events"]}
    removed_names = {item.get("rule_name") or item.get("name") for item in diff["removed_events"]}
    assert "[98] Installing uninstalling software copy" in new_names
    assert "[Persistence] Cron modification copy" in removed_names
