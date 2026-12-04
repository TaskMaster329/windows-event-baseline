"""Safe file storage under DATA_DIR. Uploaded files are never executed."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from app.config import get_settings

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def data_root() -> Path:
    path = Path(get_settings().data_dir).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def backup_root() -> Path:
    path = Path(get_settings().backup_dir).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def uploads_dir() -> Path:
    path = data_root() / "uploads"
    path.mkdir(parents=True, exist_ok=True)
    return path


def sanitize_filename(name: str) -> str:
    base = Path(name or "upload.csv").name
    cleaned = _SAFE_NAME.sub("_", base).strip("._")
    if not cleaned.lower().endswith(".csv"):
        cleaned = f"{cleaned or 'upload'}.csv"
    return cleaned[:180]


def ensure_under(root: Path, candidate: Path) -> Path:
    resolved = candidate.resolve()
    if not str(resolved).startswith(str(root.resolve())):
        raise ValueError("Путь файла выходит за пределы каталога данных.")
    return resolved


def save_upload(
    host_id: str,
    version: int,
    original_name: str,
    data: bytes,
    *,
    part_index: int | None = None,
) -> tuple[str, str]:
    digest = hashlib.sha256(data).hexdigest()
    folder = uploads_dir() / host_id
    folder.mkdir(parents=True, exist_ok=True)
    safe = sanitize_filename(original_name)
    if part_index is None:
        filename = f"v{version}_{safe}"
    else:
        filename = f"v{version}_p{part_index:02d}_{safe}"
    path = ensure_under(uploads_dir(), folder / filename)
    path.write_bytes(data)
    return str(path), digest


def storage_stats() -> dict:
    root = data_root()
    uploads = uploads_dir()
    backups = backup_root()

    def size_of(path: Path) -> int:
        if not path.exists():
            return 0
        if path.is_file():
            return path.stat().st_size
        total = 0
        for item in path.rglob("*"):
            if item.is_file():
                total += item.stat().st_size
        return total

    return {
        "data_dir": str(root),
        "backup_dir": str(backups),
        "uploads_bytes": size_of(uploads),
        "backups_bytes": size_of(backups),
        "data_bytes": size_of(root),
    }
