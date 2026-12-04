"""CSV upload parsing. Channel is never inferred when the file does not contain it."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field


@dataclass
class RowError:
    line: int
    message: str
    raw: str = ""


@dataclass
class DetectedEvent:
    event_id: int
    channel: str | None
    provider: str | None
    rows: list[int] = field(default_factory=list)


@dataclass
class ParseResult:
    encoding: str
    delimiter: str
    headers: list[str]
    row_count: int
    detected: list[DetectedEvent]
    errors: list[RowError]
    error_count: int
    unique_event_ids: list[int]


_EVENT_HEADERS = ("eventid", "eventidentifier")
_ID_HEADER = "id"
_CHANNEL_HEADERS = ("channel", "logname", "eventlog", "log")
_PROVIDER_HEADERS = ("provider", "providername", "eventsource", "source")


def _norm_header(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").strip().lower())


def decode_bytes(data: bytes) -> tuple[str, str]:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16"), "utf-16"
    for encoding in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return data.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1"), "latin-1"


def detect_delimiter(sample: str) -> str:
    header = sample.splitlines()[0] if sample.strip() else ""
    counts = {",": header.count(","), ";": header.count(";"), "\t": header.count("\t"), "|": header.count("|")}
    best = max(counts, key=counts.get)
    if counts[best] == 0:
        try:
            dialect = csv.Sniffer().sniff(sample[:8192], delimiters=",;\t|")
            return dialect.delimiter
        except csv.Error:
            return ","
    return best


def _pick(headers: list[str], names: tuple[str, ...]) -> int | None:
    normalized = [_norm_header(h) for h in headers]
    for name in names:
        if name in normalized:
            return normalized.index(name)
    return None


def parse_csv(data: bytes) -> ParseResult:
    if b"\x00" in data[:8192] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("Файл не похож на текст CSV (обнаружены двоичные данные).")
    text, encoding = decode_bytes(data)
    if not text.strip():
        raise ValueError("CSV пуст.")
    delimiter = detect_delimiter(text)
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    try:
        headers = next(reader)
    except StopIteration as exc:
        raise ValueError("CSV не содержит заголовок.") from exc
    if not any(h.strip() for h in headers):
        raise ValueError("Строка заголовка CSV пуста.")

    event_idx = _pick(headers, _EVENT_HEADERS)
    if event_idx is None:
        normalized = [_norm_header(h) for h in headers]
        if _ID_HEADER in normalized and "eventrecordid" not in normalized and "recordid" not in normalized:
            event_idx = normalized.index(_ID_HEADER)
    if event_idx is None:
        raise ValueError(
            "Не найден столбец Event ID. Ожидается заголовок EventID, Event ID, EventId или Id "
            "(Id не используется, если рядом есть EventRecordID)."
        )
    channel_idx = _pick(headers, _CHANNEL_HEADERS)
    provider_idx = _pick(headers, _PROVIDER_HEADERS)

    grouped: dict[tuple[int, str | None, str | None], DetectedEvent] = {}
    errors: list[RowError] = []
    error_count = 0
    row_count = 0
    for offset, row in enumerate(reader, start=2):
        if not row or all(not (c or "").strip() for c in row):
            continue
        row_count += 1
        raw_id = row[event_idx].strip() if event_idx < len(row) else ""
        if not raw_id:
            error_count += 1
            if len(errors) < 200:
                errors.append(RowError(offset, "Пустой Event ID", delimiter.join(row)[:300]))
            continue
        if not re.fullmatch(r"\d{1,10}", raw_id):
            error_count += 1
            if len(errors) < 200:
                errors.append(RowError(offset, f"Некорректный Event ID: {raw_id}", delimiter.join(row)[:300]))
            continue
        event_id = int(raw_id)
        if event_id > 65535:
            error_count += 1
            if len(errors) < 200:
                errors.append(RowError(offset, f"Event ID вне диапазона 0–65535: {event_id}", ""))
            continue
        channel = None
        provider = None
        if channel_idx is not None and channel_idx < len(row) and row[channel_idx].strip():
            channel = row[channel_idx].strip()
        if provider_idx is not None and provider_idx < len(row) and row[provider_idx].strip():
            provider = row[provider_idx].strip()
        key = (event_id, channel, provider)
        item = grouped.get(key)
        if item is None:
            item = DetectedEvent(event_id=event_id, channel=channel, provider=provider)
            grouped[key] = item
        item.rows.append(offset)

    detected = sorted(grouped.values(), key=lambda item: (item.event_id, item.channel or "", item.provider or ""))
    return ParseResult(
        encoding=encoding,
        delimiter=delimiter,
        headers=headers,
        row_count=row_count,
        detected=detected,
        errors=errors,
        error_count=error_count,
        unique_event_ids=sorted({item.event_id for item in detected}),
    )
