"""Host × Event ID presence matrix for an organization."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import AnalysisRun, Host, HostProfileAssignment
from app.services.analysis import serialize_host


def build_org_matrix(db: Session, organization_id: str, platform: str = "linux") -> dict:
    hosts = list(
        db.scalars(
            select(Host)
            .where(Host.organization_id == organization_id, Host.platform == platform)
            .options(
                selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
                selectinload(Host.runs).selectinload(AnalysisRun.snapshot),
            )
            .order_by(Host.hostname)
        ).all()
    )

    columns: dict[str, dict] = {}
    rows: list[dict] = []

    for host in hosts:
        latest = sorted(host.runs, key=lambda run: run.version_number, reverse=True)
        run = latest[0] if latest else None
        present: set[str] = set()
        detected_ids: list[int] = []
        if run and run.snapshot and isinstance(run.snapshot.detected, list):
            for item in run.snapshot.detected:
                if not isinstance(item, dict) or item.get("event_id") is None:
                    continue
                event_id = int(item["event_id"])
                channel = str(item.get("channel") or "")
                key = f"{event_id}|{channel}"
                present.add(key)
                detected_ids.append(event_id)
                columns.setdefault(key, {"key": key, "event_id": event_id, "channel": channel})
        host_payload = serialize_host(host)
        rows.append(
            {
                "host_id": host.id,
                "hostname": host.hostname,
                "run_id": run.id if run else None,
                "version_number": run.version_number if run else None,
                "compliance_score": run.compliance_score if run else None,
                "compliance_status": host_payload.get("compliance_status"),
                "detected_event_ids": sorted(set(detected_ids)),
                "present_set": present,
            }
        )

    ordered = sorted(columns.values(), key=lambda item: (item["event_id"], item["channel"]))
    hosts_out = []
    for row in rows:
        present = row.pop("present_set")
        hosts_out.append(
            {
                **row,
                "cells": {item["key"]: item["key"] in present for item in ordered},
            }
        )

    return {
        "organization_id": organization_id,
        "event_ids": sorted({item["event_id"] for item in ordered}),
        "columns": ordered,
        "hosts": hosts_out,
        "host_count": len(hosts_out),
        "event_count": len(ordered),
    }
