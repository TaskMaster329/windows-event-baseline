from pathlib import Path

from app.services.diffing import compare_snapshots
from app.services.engine import CatalogEntry, Detected, Requirement, analyze, compliance_score
from app.services.parser import merge_parse_results, parse_csv
from app.services.update_plan import ApplyRequest, UpdateBackend, apply_update, is_newer, parse_sha256sums, verify_checksum


FIXTURES = Path(__file__).parent / "fixtures"


def test_csv_parser_detects_event_id_and_encoding():
    data = "EventID,Channel\n4624,Security\n4625,Security\nnot-an-id,Security\n".encode("utf-8")
    result = parse_csv(data)
    assert result.unique_event_ids == [4624, 4625]
    assert result.error_count == 1
    assert result.errors[0].line == 4


def test_event_id_normalization_and_duplicates():
    data = "Event ID\n4624\n4624\n004625\n".encode("utf-8")
    result = parse_csv(data)
    assert result.unique_event_ids == [4624, 4625]
    assert result.row_count == 3


def test_siem_event_source_windows_event_event_id_column():
    data = (
        "event_source_windows_event_event_id,host\n"
        "4624,dc01\n"
        "1102,dc01\n"
    ).encode("utf-8")
    result = parse_csv(data)
    assert result.unique_event_ids == [1102, 4624]
    assert "event_source_windows_event_event_id" in result.headers


def test_siem_channel_column_keeps_same_event_id_apart():
    data = (
        "event_source_windows_event_event_id,event_source_windows_event_channel\n"
        "4624,Security\n"
        "4624,System\n"
    ).encode("utf-8")
    result = parse_csv(data)
    assert [(item.event_id, item.channel) for item in result.detected] == [
        (4624, "Security"),
        (4624, "System"),
    ]


def test_compliance_score_weights_and_zero_division():
    reqs = [
        Requirement(4624, "Security", "", "logon", "critical", True, True),
        Requirement(4625, "Security", "", "fail", "high", True, True),
        Requirement(4634, "Security", "", "logoff", "low", False, True),
    ]
    score = compliance_score(reqs, {"4624|security|"})
    assert score.weight_total == 15
    assert score.weight_present == 10
    assert score.percent == 66.67
    empty = compliance_score([], set())
    assert empty.percent is None


def test_missing_unknown_out_of_baseline():
    requirements = [
        Requirement(4624, "Security", "Microsoft-Windows-Security-Auditing", "An account was successfully logged on", "critical", True, True),
        Requirement(1102, "Security", "Microsoft-Windows-Security-Auditing", "The audit log was cleared", "critical", True, True),
    ]
    catalog = [
        CatalogEntry(4624, "Security", "Microsoft-Windows-Security-Auditing", "logon", severity="critical"),
        CatalogEntry(4688, "Security", "Microsoft-Windows-Security-Auditing", "process", severity="critical"),
        CatalogEntry(1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", "process", severity="high"),
        CatalogEntry(1, "Security", "Microsoft-Windows-Security-Auditing", "other", severity="low"),
    ]
    detected = [Detected(4624), Detected(4688), Detected(99999), Detected(1)]
    result = analyze(detected, requirements, catalog)
    statuses = {item.event_id: item.status for item in result.findings if item.status in {"present", "missing", "unknown", "out_of_baseline"}}
    assert statuses[4624] == "present"
    assert statuses[1102] == "missing"
    assert statuses[99999] == "unknown"
    assert statuses[4688] == "out_of_baseline"
    assert result.critical_missing == 1
    assert any(item.ambiguity for item in result.findings if item.event_id == 1)


def test_multi_profile_union_dedup():
    requirements = [
        Requirement(4624, "Security", "", "a", "critical", True, True, profiles=["domain_controller"]),
        Requirement(4624, "Security", "", "a", "high", True, True, profiles=["dns_server"]),
        Requirement(4768, "Security", "", "tgt", "critical", True, True, profiles=["domain_controller"]),
    ]
    result = analyze([Detected(4624)], requirements, [CatalogEntry(4624, "Security", "", "a")])
    present = [item for item in result.findings if item.status == "present"]
    missing = [item for item in result.findings if item.status == "missing"]
    assert len(present) == 1
    assert set(present[0].profile_codes) == {"domain_controller", "dns_server"}
    assert present[0].severity == "critical"
    assert missing[0].event_id == 4768


def test_version_comparison_and_regression():
    previous = {
        "detected": [{"event_id": 4624, "channel": None, "provider": None}],
        "requirements": [
            {"key": "4624||", "event_id": 4624, "channel": "", "provider": "", "name": "logon", "severity": "critical", "mandatory": True, "applicable": True},
            {"key": "1102||", "event_id": 1102, "channel": "", "provider": "", "name": "clear", "severity": "critical", "mandatory": True, "applicable": True},
        ],
    }
    current = {
        "detected": [{"event_id": 4688, "channel": None, "provider": None}],
        "requirements": previous["requirements"],
    }
    diff = compare_snapshots(previous, current, 50.0, 0.0)
    assert any(item["event_id"] == 4688 for item in diff["new_events"])
    assert any(item["event_id"] == 4624 for item in diff["removed_events"])
    assert any(item["event_id"] == 4624 for item in diff["regressions"])
    assert any(item["event_id"] == 4624 for item in diff["new_gaps"])


def test_update_check_semver_and_checksum_and_rollback():
    assert is_newer("1.1.0", "1.0.0")
    assert not is_newer("1.0.0", "1.0.0")
    digest = __import__("hashlib").sha256(b"x").hexdigest()
    sums = parse_sha256sums(f"{digest}  api.digest\n")
    verify_checksum("api.digest", b"x", sums)

    class Fake(UpdateBackend):
        def __init__(self):
            self.images = {"api": "repo@sha256:" + "1" * 64, "frontend": "repo@sha256:" + "2" * 64}
            self.override = dict(self.images)
            self.fail_health = True
            self.restored = False

        def backup(self):
            return "/tmp/backup.sql"

        def current_images(self):
            return dict(self.images)

        def pull(self, repository, digest):
            return None

        def write_override(self, images):
            self.override = images

        def recreate(self):
            return None

        def healthy(self):
            if self.fail_health and not self.restored:
                return False
            return True

        def restore(self, backup_path):
            self.restored = True
            self.override = dict(self.images)

    fake = Fake()
    digest = "sha256:" + "3" * 64
    result = apply_update(
        fake,
        ApplyRequest(version="1.1.0", images={"api": "ghcr.io/x/api", "frontend": "ghcr.io/x/web"}, digests={"api": digest, "frontend": digest}),
        {"api": "ghcr.io/x/api", "frontend": "ghcr.io/x/web"},
    )
    assert result.rolled_back is True
    assert result.status == "rolled_back"


def test_fixture_csvs_parse():
    for name in ("dc.csv", "member.csv", "workstation.csv"):
        result = parse_csv((FIXTURES / name).read_bytes())
        assert result.unique_event_ids


def test_merge_weekly_exports_unions_event_ids():
    week1 = parse_csv(b"EventID\n4624\n4625\n")
    week2 = parse_csv(b"EventID\n4625\n1102\n")
    merged = merge_parse_results([("week1.csv", week1), ("week2.csv", week2)])
    assert merged.unique_event_ids == [1102, 4624, 4625]
    assert merged.row_count == 4
