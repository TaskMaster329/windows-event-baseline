"""Role → permission map. Superadmin always has every permission."""

from __future__ import annotations

from typing import Iterable

# Stable permission identifiers used by API deps and the frontend nav.
ALL_PERMISSIONS: tuple[str, ...] = (
    "hosts.read",
    "hosts.write",
    "hosts.delete",
    "upload.run",
    "analyses.read",
    "analyses.export",
    "matrix.read",
    "baselines.read",
    "baselines.write",
    "catalog.read",
    "catalog.write",
    "org.read",
    "org.write",
    "org.members.read",
    "org.members.write",
    "org.create",
    "settings.read",
    "settings.write",
    "updates.check",
    "updates.apply",
    "audit.read",
    "users.manage",
    "roles.read",
)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "analyst": frozenset(
        {
            "hosts.read",
            "hosts.write",
            "upload.run",
            "analyses.read",
            "analyses.export",
            "matrix.read",
            "baselines.read",
            "catalog.read",
            "org.read",
            "settings.read",
            "roles.read",
        }
    ),
    "admin": frozenset(
        {
            "hosts.read",
            "hosts.write",
            "hosts.delete",
            "upload.run",
            "analyses.read",
            "analyses.export",
            "matrix.read",
            "baselines.read",
            "baselines.write",
            "catalog.read",
            "catalog.write",
            "org.read",
            "org.write",
            "org.members.read",
            "org.members.write",
            "settings.read",
            "settings.write",
            "updates.check",
            "updates.apply",
            "audit.read",
            "roles.read",
        }
    ),
    # Owner: everything in-org except global cross-tenant user directory.
    "owner": frozenset(p for p in ALL_PERMISSIONS if p != "users.manage"),
}


def permissions_for(role: str, *, is_superadmin: bool = False) -> list[str]:
    if is_superadmin:
        return list(ALL_PERMISSIONS)
    return sorted(ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["analyst"]))


def has_permission(role: str, permission: str, *, is_superadmin: bool = False) -> bool:
    return permission in permissions_for(role, is_superadmin=is_superadmin)


def roles_catalog() -> list[dict]:
    return [
        {
            "id": role,
            "name": role,
            "permissions": sorted(perms),
            "description": {
                "analyst": "Загрузка CSV, просмотр хостов и анализов. Без админ-разделов.",
                "admin": "Управление хостами, организацией, baseline/каталогом, участниками и обновлениями.",
                "owner": "Полный доступ в организации, включая создание org и аудит.",
            }.get(role, ""),
        }
        for role, perms in ROLE_PERMISSIONS.items()
    ]


def ensure_permissions(have: Iterable[str], *needed: str) -> bool:
    bag = set(have)
    return all(item in bag for item in needed)
