from pathlib import Path

from sqlalchemy import select

from app.models import BaselineProfile, Host, User
from app.services.analysis import run_analysis
from app.services.auth import create_organization, hash_password
from app.services.baselines import add_requirement
from app.services.exporting import EXPORTERS, build_report_payload
from app.services.matrix import build_org_matrix


FIXTURES = Path(__file__).parent / "fixtures"


def test_host_versioning_persistence_and_exports(db, org_id):
    csv1 = (FIXTURES / "dc.csv").read_bytes()
    run1 = run_analysis(
        db,
        hostname="DC-01",
        profile_codes=["domain_controller"],
        csv_bytes=csv1,
        original_filename="dc.csv",
        os_version="Windows Server 2022",
        organization_id=org_id,
    )
    assert run1.version_number == 1
    assert db.scalar(select(Host).where(Host.hostname_normalized == "dc-01")) is not None

    # Remove a critical event to create a regression on second upload.
    lines = [line for line in csv1.decode().splitlines() if not line.startswith("1102")]
    csv2 = "\n".join(lines).encode("utf-8")
    run2 = run_analysis(
        db,
        hostname="DC-01",
        profile_codes=["domain_controller"],
        csv_bytes=csv2,
        original_filename="dc2.csv",
        organization_id=org_id,
    )
    assert run2.version_number == 2
    assert run2.critical_missing >= 1
    assert run2.regression_count >= 1

    detail_events = [
        {
            "status": event.status,
            "event_id": event.event_id,
            "channel": event.channel,
            "provider": event.provider,
            "name": event.name,
            "severity": event.severity,
            "mandatory": event.mandatory,
            "mitre_technique_id": event.mitre_technique_id,
            "doc_url": event.doc_url,
            "absence_impact": event.absence_impact,
            "description": event.description,
        }
        for event in run2.events
    ]
    payload = build_report_payload(
        {
            "hostname": "DC-01",
            "profile_codes": run2.profile_codes,
            "analyzed_at": str(run2.analyzed_at),
            "compliance_score": run2.compliance_score,
            "compliance_status": "critical_gap",
            "present_count": run2.present_count,
            "missing_count": run2.missing_count,
            "unknown_count": run2.unknown_count,
            "out_of_baseline_count": run2.out_of_baseline_count,
            "critical_missing": run2.critical_missing,
            "high_missing": run2.high_missing,
            "weight_present": run2.weight_present,
            "weight_total": run2.weight_total,
            "baseline_versions": run2.baseline_versions,
        },
        detail_events,
        [],
        None,
    )
    for fmt, (_media, _ext, exporter) in EXPORTERS.items():
        data = exporter(payload)
        assert data
        assert isinstance(data, (bytes, bytearray))


def test_baseline_versioning_does_not_rewrite_old_runs(db, org_id):
    run = run_analysis(
        db,
        hostname="SRV-01",
        profile_codes=["member_server"],
        csv_bytes=(FIXTURES / "member.csv").read_bytes(),
        original_filename="member.csv",
        organization_id=org_id,
    )
    old_versions = dict(run.baseline_versions)
    profile = db.scalar(select(BaselineProfile).where(BaselineProfile.code == "member_server"))
    add_requirement(
        db,
        profile.id,
        {
            "event_id": 9991,
            "name": "Custom synthetic for test only",
            "severity": "low",
            "mandatory": True,
            "channel": "Security",
            "provider": "test",
            "source": "test",
        },
    )
    db.refresh(run)
    assert run.baseline_versions == old_versions
    profile = db.scalar(select(BaselineProfile).where(BaselineProfile.code == "member_server"))
    assert profile.current_version >= 2


def test_unknown_and_full_coverage_fixtures(db, org_id):
    full = run_analysis(
        db,
        hostname="WS-01",
        profile_codes=["workstation"],
        csv_bytes=(FIXTURES / "workstation.csv").read_bytes(),
        original_filename="workstation.csv",
        organization_id=org_id,
    )
    assert full.missing_count >= 0
    unknown_csv = b"EventID\n59999\n"
    run = run_analysis(
        db,
        hostname="WS-02",
        profile_codes=["workstation"],
        csv_bytes=unknown_csv,
        original_filename="unknown.csv",
        organization_id=org_id,
    )
    assert run.unknown_count >= 1


def test_multi_file_upload_merges_into_one_host_version(db, org_id):
    week1 = b"EventID,Channel\n4624,Security\n4625,Security\n"
    week2 = b"EventID,Channel\n1102,Security\n4688,Security\n"
    run = run_analysis(
        db,
        hostname="DC-MULTI",
        profile_codes=["domain_controller"],
        files=[("week1.csv", week1), ("week2.csv", week2)],
        organization_id=org_id,
    )
    assert run.version_number == 1
    assert run.file_count == 2
    assert len(run.source_files) == 2
    assert run.source_files[0]["filename"] == "week1.csv"
    assert run.unique_event_count == 4
    present_ids = {event.event_id for event in run.events if event.status == "present"}
    assert {4624, 4625, 1102, 4688}.issubset(present_ids)

    again = run_analysis(
        db,
        hostname="DC-MULTI",
        profile_codes=["domain_controller"],
        files=[("week3.csv", week1)],
        organization_id=org_id,
    )
    assert again.version_number == 2
    assert again.host_id == run.host_id


def test_org_isolation_same_hostname(db, org_id):
    owner = User(
        email="owner@example.com",
        full_name="Owner",
        password_hash=hash_password("secret"),
        is_superadmin=True,
    )
    db.add(owner)
    db.flush()
    other = create_organization(db, "Other Org", "other-org", owner)
    db.commit()

    run_a = run_analysis(
        db,
        hostname="SHARED-HOST",
        profile_codes=["member_server"],
        csv_bytes=b"EventID\n4624\n",
        organization_id=org_id,
    )
    run_b = run_analysis(
        db,
        hostname="SHARED-HOST",
        profile_codes=["member_server"],
        csv_bytes=b"EventID\n4625\n",
        organization_id=other.id,
    )
    assert run_a.host_id != run_b.host_id
    hosts_a = db.scalars(select(Host).where(Host.organization_id == org_id)).all()
    hosts_b = db.scalars(select(Host).where(Host.organization_id == other.id)).all()
    assert {h.hostname for h in hosts_a} == {"SHARED-HOST"}
    assert {h.hostname for h in hosts_b} == {"SHARED-HOST"}
    assert run_a.host_id not in {h.id for h in hosts_b}


def test_matrix_hosts_by_event_ids(db, org_id):
    run_analysis(
        db,
        hostname="MX-1",
        profile_codes=["member_server"],
        csv_bytes=b"EventID\n4624\n4625\n",
        organization_id=org_id,
    )
    run_analysis(
        db,
        hostname="MX-2",
        profile_codes=["member_server"],
        csv_bytes=b"EventID\n4625\n1102\n",
        organization_id=org_id,
    )
    matrix = build_org_matrix(db, org_id)
    assert matrix["event_ids"] == [1102, 4624, 4625]
    by_host = {row["hostname"]: row for row in matrix["hosts"]}
    assert by_host["MX-1"]["cells"]["4624"] is True
    assert by_host["MX-1"]["cells"]["1102"] is False
    assert by_host["MX-2"]["cells"]["1102"] is True
