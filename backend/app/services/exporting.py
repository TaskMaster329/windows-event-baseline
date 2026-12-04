"""Report export: CSV/JSON/XLSX/HTML/PDF with CSV-injection protection."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone

from openpyxl import Workbook
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.domain import ABSENCE_DISCLAIMER


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _event_rows(events: list[dict]) -> list[list[str]]:
    rows = [["status", "event_id", "channel", "provider", "name", "severity", "mandatory", "mitre", "doc_url"]]
    for item in events:
        rows.append(
            [
                _csv_safe(item.get("status")),
                _csv_safe(item.get("event_id")),
                _csv_safe(item.get("channel")),
                _csv_safe(item.get("provider")),
                _csv_safe(item.get("name")),
                _csv_safe(item.get("severity")),
                _csv_safe(item.get("mandatory")),
                _csv_safe(item.get("mitre_technique_id")),
                _csv_safe(item.get("doc_url")),
            ]
        )
    return rows


def build_report_payload(run: dict, events: list[dict], recommendations: list[dict], diff: dict | None) -> dict:
    missing = [item for item in events if item.get("status") == "missing"]
    critical = [item for item in missing if item.get("severity") == "critical" and item.get("mandatory")]
    high = [item for item in missing if item.get("severity") == "high" and item.get("mandatory")]
    return {
        "hostname": run.get("hostname"),
        "windows_profiles": run.get("profile_codes"),
        "analyzed_at": run.get("analyzed_at"),
        "compliance_score": run.get("compliance_score"),
        "compliance_status": run.get("compliance_status"),
        "statistics": {
            "present": run.get("present_count"),
            "missing": run.get("missing_count"),
            "unknown": run.get("unknown_count"),
            "out_of_baseline": run.get("out_of_baseline_count"),
            "critical_missing": run.get("critical_missing"),
            "high_missing": run.get("high_missing"),
            "weight_present": run.get("weight_present"),
            "weight_total": run.get("weight_total"),
        },
        "baseline_versions": run.get("baseline_versions"),
        "critical_missing_events": critical,
        "high_missing_events": high,
        "missing_events": missing,
        "unknown_events": [item for item in events if item.get("status") == "unknown"],
        "out_of_baseline_events": [item for item in events if item.get("status") == "out_of_baseline"],
        "recommendations": recommendations,
        "diff": diff or {},
        "disclaimer": ABSENCE_DISCLAIMER,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def export_json(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def export_csv(payload: dict) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["field", "value"])
    for key in (
        "hostname",
        "compliance_score",
        "compliance_status",
        "analyzed_at",
    ):
        writer.writerow([_csv_safe(key), _csv_safe(payload.get(key))])
    writer.writerow([])
    for row in _event_rows(payload.get("missing_events") or []):
        writer.writerow(row)
    return buffer.getvalue().encode("utf-8-sig")


def export_xlsx(payload: dict) -> bytes:
    wb = Workbook()
    summary = wb.active
    summary.title = "Summary"
    summary.append(["Поле", "Значение"])
    for key, value in [
        ("Hostname", payload.get("hostname")),
        ("Profiles", ", ".join(payload.get("windows_profiles") or [])),
        ("Analyzed at", payload.get("analyzed_at")),
        ("Compliance Score", payload.get("compliance_score")),
        ("Status", payload.get("compliance_status")),
        ("Critical Missing", payload.get("statistics", {}).get("critical_missing")),
        ("High Missing", payload.get("statistics", {}).get("high_missing")),
        ("Disclaimer", payload.get("disclaimer")),
    ]:
        summary.append([_csv_safe(key), _csv_safe(value)])

    missing = wb.create_sheet("Missing")
    for row in _event_rows(payload.get("missing_events") or []):
        missing.append(row)

    unknown = wb.create_sheet("Unknown")
    for row in _event_rows(payload.get("unknown_events") or []):
        unknown.append(row)

    recs = wb.create_sheet("Recommendations")
    recs.append(["category", "event_id", "text", "basis"])
    for item in payload.get("recommendations") or []:
        recs.append(
            [
                _csv_safe(item.get("category")),
                _csv_safe(item.get("event_id")),
                _csv_safe(item.get("text")),
                _csv_safe(item.get("basis")),
            ]
        )

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def export_html(payload: dict) -> bytes:
    stats = payload.get("statistics") or {}
    missing_rows = "".join(
        f"<tr class='sev-{html.escape(str(item.get('severity') or ''))}'>"
        f"<td>{html.escape(str(item.get('event_id')))}</td>"
        f"<td>{html.escape(str(item.get('name') or ''))}</td>"
        f"<td>{html.escape(str(item.get('severity') or ''))}</td>"
        f"<td>{html.escape(str(item.get('channel') or ''))}</td>"
        f"<td>{html.escape(str(item.get('absence_impact') or item.get('description') or ''))}</td>"
        f"</tr>"
        for item in payload.get("missing_events") or []
    )
    body = f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Отчёт WEBA — {html.escape(str(payload.get('hostname')))}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#111;background:#f7f7f5}}
h1,h2{{margin:0 0 8px}} .meta{{color:#555;margin-bottom:16px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.card{{background:#fff;border:1px solid #ddd;padding:12px 16px;min-width:140px}}
.score{{font-size:28px;font-weight:700}}
.critical{{color:#b91c1c}} .high{{color:#c2410c}}
table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left;vertical-align:top}}
th{{background:#eee}} .sev-critical{{background:#fee2e2}} .sev-high{{background:#ffedd5}}
.note{{margin-top:20px;padding:12px;background:#fff7ed;border:1px solid #fdba74}}
</style></head><body>
<h1>Windows Event Baseline Compliance</h1>
<div class="meta">Хост: <strong>{html.escape(str(payload.get('hostname')))}</strong> ·
Профили: {html.escape(', '.join(payload.get('windows_profiles') or []))} ·
Дата: {html.escape(str(payload.get('analyzed_at')))}</div>
<div class="cards">
<div class="card"><div>Compliance Score</div><div class="score">{html.escape(str(payload.get('compliance_score')))}%</div></div>
<div class="card"><div>Present</div><div class="score">{html.escape(str(stats.get('present')))}</div></div>
<div class="card"><div>Missing</div><div class="score">{html.escape(str(stats.get('missing')))}</div></div>
<div class="card critical"><div>Critical Missing</div><div class="score">{html.escape(str(stats.get('critical_missing')))}</div></div>
<div class="card high"><div>High Missing</div><div class="score">{html.escape(str(stats.get('high_missing')))}</div></div>
</div>
<p>Статус: <strong>{html.escape(str(payload.get('compliance_status')))}</strong>. Высокий процент не скрывает критический пробел.</p>
<h2>Missing Events</h2>
<table><thead><tr><th>Event ID</th><th>Name</th><th>Severity</th><th>Channel</th><th>Impact / Notes</th></tr></thead>
<tbody>{missing_rows or '<tr><td colspan="5">Нет отсутствующих обязательных событий</td></tr>'}</tbody></table>
<div class="note">{html.escape(str(payload.get('disclaimer')))}</div>
</body></html>"""
    return body.encode("utf-8")


def export_pdf(payload: dict) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm, bottomMargin=14 * mm)
    styles = getSampleStyleSheet()
    title = ParagraphStyle("TitleRU", parent=styles["Heading1"], fontSize=16, spaceAfter=8)
    h2 = ParagraphStyle("H2RU", parent=styles["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=6)
    body = ParagraphStyle("BodyRU", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("SmallRU", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.HexColor("#444444"))

    stats = payload.get("statistics") or {}
    story = [
        Paragraph("Windows Event Baseline Compliance Analyzer", title),
        Paragraph(
            f"Хост: <b>{html.escape(str(payload.get('hostname')))}</b> · "
            f"Профили: {html.escape(', '.join(payload.get('windows_profiles') or []))} · "
            f"Дата: {html.escape(str(payload.get('analyzed_at')))}",
            body,
        ),
        Spacer(1, 6),
        Paragraph(
            f"Compliance Score: <b>{html.escape(str(payload.get('compliance_score')))}%</b> · "
            f"Статус: <b>{html.escape(str(payload.get('compliance_status')))}</b> · "
            f"Critical Missing: <b>{html.escape(str(stats.get('critical_missing')))}</b> · "
            f"High Missing: <b>{html.escape(str(stats.get('high_missing')))}</b>",
            body,
        ),
        Paragraph("Высокий Compliance Score не отменяет наличие Critical Missing.", small),
        Paragraph("Critical / High Missing", h2),
    ]

    rows = [["Event ID", "Name", "Severity", "Channel"]]
    for item in (payload.get("critical_missing_events") or []) + (payload.get("high_missing_events") or []):
        rows.append(
            [
                str(item.get("event_id")),
                str(item.get("name") or "")[:60],
                str(item.get("severity") or ""),
                str(item.get("channel") or "")[:28],
            ]
        )
    if len(rows) == 1:
        rows.append(["—", "Критических и высоких пробелов нет", "—", "—"])
    table = Table(rows, colWidths=[22 * mm, 90 * mm, 25 * mm, 40 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9ca3af")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(table)
    story.append(Paragraph("Рекомендации (направления проверки)", h2))
    for item in (payload.get("recommendations") or [])[:40]:
        story.append(
            Paragraph(
                f"[{html.escape(str(item.get('category')))}] Event {html.escape(str(item.get('event_id')))}: "
                f"{html.escape(str(item.get('text')))}",
                small,
            )
        )
    story.append(Paragraph("Ограничение интерпретации", h2))
    story.append(Paragraph(html.escape(str(payload.get("disclaimer"))), small))
    doc.build(story)
    return buffer.getvalue()


EXPORTERS = {
    "json": ("application/json", "json", export_json),
    "csv": ("text/csv", "csv", export_csv),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx", export_xlsx),
    "html": ("text/html", "html", export_html),
    "pdf": ("application/pdf", "pdf", export_pdf),
}
