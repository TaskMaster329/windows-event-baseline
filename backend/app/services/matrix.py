"""Host × Event ID presence matrix for an organization."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import AnalysisRun, Host, HostProfileAssignment
from app.services.analysis import serialize_host


def build_org_matrix(db: Session, organization_id: str) -> dict:
    hosts = list(
        db.scalars(
            select(Host)
            .where(Host.organization_id == organization_id)
            .options(
                selectinload(Host.assignments).selectinload(HostProfileAssignment.profile),
                selectinload(Host.runs).selectinload(AnalysisRun.snapshot),
            )
            .order_by(Host.hostname)
        ).all()
    )

    event_ids: set[int] = set()
    rows: list[dict] = []

    for host in hosts:
        latest = sorted(host.runs, key=lambda run: run.version_number, reverse=True)
        run = latest[0] if latest else None
        detected_ids: list[int] = []
        if run and run.snapshot and isinstance(run.snapshot.detected, list):
            detected_ids = sorted(
                {
                    int(item["event_id"])
                    for item in run.snapshot.detected
                    if isinstance(item, dict) and item.get("event_id") is not None
                }
            )
        event_ids.update(detected_ids)
        host_payload = serialize_host(host)
        rows.append(
            {
                "host_id": host.id,
                "hostname": host.hostname,
                "run_id": run.id if run else None,
                "version_number": run.version_number if run else None,
                "compliance_score": run.compliance_score if run else None,
                "compliance_status": host_payload.get("compliance_status"),
                "detected_event_ids": detected_ids,
                "present_set": set(detected_ids),
            }
        )

    ordered_ids = sorted(event_ids)
    hosts_out = []
    for row in rows:
        present = row.pop("present_set")
        hosts_out.append(
            {
                **{k: v for k, v in row.items() if k != "present_set"},
                "cells": {str(event_id): (event_id in present) for event_id in ordered_ids},
            }
        )

    return {
        "organization_id": organization_id,
        "event_ids": ordered_ids,
        "hosts": hosts_out,
        "host_count": len(hosts_out),
        "event_count": len(ordered_ids),
    }
