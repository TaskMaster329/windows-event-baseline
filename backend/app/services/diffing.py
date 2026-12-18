"""Compare two immutable analysis snapshots.

Telemetry changes and baseline-definition changes are returned separately.
A regression is a critical requirement that both versions expected, that the
previous upload contained, and that the new upload does not.
"""

from __future__ import annotations


def _detected_map(snapshot: dict) -> dict[str, dict]:
    result = {}
    for item in snapshot.get("detected") or []:
        if not isinstance(item, dict):
            continue
        # Rule-mode snapshots store SIEM correlation rules, not numeric event IDs.
        if item.get("rule_mode") and "event_id" not in item and "rule_name" not in item:
            continue
        rule_name = str(item.get("rule_name") or "").strip()
        if rule_name and "event_id" not in item:
            result[f"rule|{rule_name}"] = item
            continue
        if "event_id" not in item:
            continue
        key = f"{item['event_id']}|{(item.get('channel') or '').lower()}|{(item.get('provider') or '').lower()}"
        result[key] = item
    return result


def _req_map(snapshot: dict) -> dict[str, dict]:
    return {item["key"]: item for item in snapshot.get("requirements") or []}


def _present_keys(snapshot: dict) -> set[str]:
    detected = list(_detected_map(snapshot).values())
    present = set()
    for req in snapshot.get("requirements") or []:
        if _requirement_matched(req, detected):
            present.add(req["key"])
    return present


def _requirement_matched(req: dict, detected: list[dict]) -> bool:
    for row in detected:
        if "event_id" not in row:
            continue
        if int(row["event_id"]) != int(req["event_id"]):
            continue
        if row.get("channel") and req.get("channel") and str(row["channel"]).lower() != str(req["channel"]).lower():
            continue
        if row.get("provider") and req.get("provider") and str(row["provider"]).lower() != str(req["provider"]).lower():
            continue
        return True
    return False


def _brief(item: dict, extra: dict | None = None) -> dict:
    data = {
        "event_id": item.get("event_id"),
        "channel": item.get("channel") or "",
        "provider": item.get("provider") or "",
        "name": item.get("name") or item.get("rule_name") or "",
        "severity": item.get("severity") or "",
        "key": item.get("key") or "",
    }
    if item.get("rule_name"):
        data["rule_name"] = item.get("rule_name")
    if extra:
        data.update(extra)
    return data


def compare_snapshots(previous: dict | None, current: dict, previous_score: float | None, current_score: float | None) -> dict:
    if not previous:
        return {
            "has_previous": False,
            "new_events": [],
            "removed_events": [],
            "new_gaps": [],
            "resolved_gaps": [],
            "regressions": [],
            "improvements": [],
            "baseline_changed": False,
            "baseline_changes": [],
            "score_delta": None,
            "note": "Предыдущей версии анализа нет.",
        }

    prev_detected = _detected_map(previous)
    curr_detected = _detected_map(current)
    new_keys = sorted(set(curr_detected) - set(prev_detected))
    removed_keys = sorted(set(prev_detected) - set(curr_detected))

    prev_reqs = _req_map(previous)
    curr_reqs = _req_map(current)
    prev_present = _present_keys(previous)
    curr_present = _present_keys(current)

    def is_gap(reqs: dict[str, dict], present: set[str], key: str) -> bool:
        req = reqs.get(key)
        return bool(req and req.get("mandatory") and req.get("applicable", True) and key not in present)

    prev_gaps = {key for key in prev_reqs if is_gap(prev_reqs, prev_present, key)}
    curr_gaps = {key for key in curr_reqs if is_gap(curr_reqs, curr_present, key)}

    baseline_changes = []
    for key in sorted(set(curr_reqs) - set(prev_reqs)):
        baseline_changes.append({"change": "added", **_brief(curr_reqs[key])})
    for key in sorted(set(prev_reqs) - set(curr_reqs)):
        baseline_changes.append({"change": "removed", **_brief(prev_reqs[key])})
    for key in sorted(set(curr_reqs) & set(prev_reqs)):
        fields = []
        for field in ("severity", "mandatory", "applicable"):
            if prev_reqs[key].get(field) != curr_reqs[key].get(field):
                fields.append(field)
        if fields:
            baseline_changes.append({"change": "modified", "fields": fields, **_brief(curr_reqs[key])})

    new_gaps = []
    for key in sorted(curr_gaps - prev_gaps):
        introduced = key not in prev_reqs
        new_gaps.append(_brief(curr_reqs[key], {"because_baseline_changed": introduced}))
    resolved = []
    for key in sorted(prev_gaps - curr_gaps):
        if key in curr_reqs and key in curr_present:
            resolved.append(_brief(curr_reqs[key], {"because_baseline_changed": False}))
        elif key not in curr_reqs:
            resolved.append(_brief(prev_reqs[key], {"because_baseline_changed": True}))

    regressions = []
    for key, req in curr_reqs.items():
        if req.get("severity") != "critical" or not req.get("mandatory") or not req.get("applicable", True):
            continue
        if key not in prev_reqs:
            continue
        if key in prev_present and key not in curr_present:
            regressions.append(_brief(req))

    improvements = list(resolved)
    for key in sorted(curr_present - prev_present):
        if key in curr_reqs and key in prev_reqs:
            improvements.append(_brief(curr_reqs[key], {"kind": "new_coverage"}))

    score_delta = None
    if previous_score is not None and current_score is not None:
        score_delta = round(current_score - previous_score, 2)

    return {
        "has_previous": True,
        "new_events": [_brief(curr_detected[key]) for key in new_keys],
        "removed_events": [_brief(prev_detected[key]) for key in removed_keys],
        "new_gaps": new_gaps,
        "resolved_gaps": resolved,
        "regressions": regressions,
        "improvements": improvements,
        "baseline_changed": bool(baseline_changes),
        "baseline_changes": baseline_changes,
        "score_delta": score_delta,
        "note": (
            "Изменение эталона показано отдельно и не считается изменением фактического набора событий."
            if baseline_changes
            else ""
        ),
    }
