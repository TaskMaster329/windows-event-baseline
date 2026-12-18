"""Event Analyzer product modes: Linux (LEBA) and Windows (WEBA)."""

from __future__ import annotations

from fastapi import Header, HTTPException

PLATFORMS = ("linux", "windows")
DEFAULT_PLATFORM = "linux"
PLATFORM_LABELS = {
    "linux": "LEBA",
    "windows": "WEBA",
}
PLATFORM_TITLES = {
    "linux": "Linux",
    "windows": "Windows",
}


def normalize_platform(value: str | None) -> str:
    raw = (value or DEFAULT_PLATFORM).strip().lower()
    if raw in {"leba", "linux"}:
        return "linux"
    if raw in {"weba", "windows", "win"}:
        return "windows"
    if raw not in PLATFORMS:
        raise ValueError("Платформа: linux или windows.")
    return raw


def get_platform(
    x_platform: str | None = Header(default=None, alias="X-Platform"),
) -> str:
    try:
        return normalize_platform(x_platform)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
