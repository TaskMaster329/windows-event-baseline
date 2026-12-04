"""Pure update planning: semver, checksums, image allowlist, rollback decision.

The web application does not talk to the Docker socket. A separate updater
process performs the privileged steps and uses this module for decisions.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_IMAGE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?$|^[a-z0-9][a-z0-9._-]{0,127}$")

ALLOWED_DOWNLOAD_HOSTS = {
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}


def parse_semver(value: str) -> tuple[int, int, int] | None:
    match = _SEMVER.match((value or "").strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_newer(latest: str, current: str) -> bool:
    new = parse_semver(latest)
    old = parse_semver(current)
    if new is None or old is None:
        return False
    return new > old


def select_latest_stable(releases: list[dict]) -> dict | None:
    best = None
    best_ver = None
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        ver = parse_semver(release.get("tag_name") or "")
        if ver is None:
            continue
        if best_ver is None or ver > best_ver:
            best = release
            best_ver = ver
    return best


def validate_digest(value: str) -> str:
    digest = (value or "").strip().lower()
    if not _DIGEST.match(digest):
        raise ValueError("Ожидается digest вида sha256:<64 hex>.")
    return digest


def image_repository(reference: str) -> str:
    ref = (reference or "").strip()
    if "@" in ref:
        ref = ref.split("@", 1)[0]
    if ":" in ref.rsplit("/", 1)[-1]:
        ref = ref.rsplit(":", 1)[0]
    return ref.lower()


def validate_image_repository(reference: str) -> str:
    repo = image_repository(reference)
    if not repo or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,200}", repo):
        raise ValueError("Некорректное имя образа.")
    return repo


def validate_tag(tag: str) -> str:
    value = tag.strip()
    if value.startswith("v") and parse_semver(value):
        value = value[1:]
    if not _TAG.match(value):
        raise ValueError("Некорректный тег релиза.")
    return value


def url_allowed(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host in ALLOWED_DOWNLOAD_HOSTS


def parse_sha256sums(text: str) -> dict[str, str]:
    sums = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([a-fA-F0-9]{64})\s+\*?(\S+)$", line)
        if not match:
            raise ValueError(f"Строка SHA256SUMS не распознана: {line[:80]}")
        sums[match.group(2)] = match.group(1).lower()
    return sums


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_checksum(filename: str, data: bytes, sums: dict[str, str]) -> None:
    expected = sums.get(filename)
    if not expected:
        raise ValueError(f"Файл {filename} отсутствует в SHA256SUMS.")
    actual = sha256_bytes(data)
    if actual != expected:
        raise ValueError(f"SHA-256 не совпал для {filename}.")


def parse_digest_file(data: bytes) -> str:
    text = data.decode("utf-8").strip()
    # Accept either a bare digest or repo@sha256:...
    if "@" in text:
        text = text.split("@", 1)[1].strip()
    return validate_digest(text)


@dataclass
class ApplyRequest:
    version: str
    images: dict[str, str]
    digests: dict[str, str]
    asset_sha256: dict[str, str] = field(default_factory=dict)


@dataclass
class ApplyResult:
    status: str
    backup_path: str = ""
    previous_images: dict[str, str] = field(default_factory=dict)
    message: str = ""
    rolled_back: bool = False


class UpdateError(Exception):
    pass


class UpdateBackend:
    def backup(self) -> str:
        raise NotImplementedError

    def current_images(self) -> dict[str, str]:
        raise NotImplementedError

    def pull(self, repository: str, digest: str) -> None:
        raise NotImplementedError

    def write_override(self, images: dict[str, str]) -> None:
        raise NotImplementedError

    def recreate(self) -> None:
        raise NotImplementedError

    def healthy(self) -> bool:
        raise NotImplementedError

    def restore(self, backup_path: str) -> None:
        raise NotImplementedError


def apply_update(backend: UpdateBackend, request: ApplyRequest, allowed_repositories: dict[str, str]) -> ApplyResult:
    """Backup, pull by digest, recreate api/frontend, roll back on failed health.

    Database restore runs only after the new containers were started, because
    that is when migrations may already have changed the schema.
    """
    for role, digest in request.digests.items():
        validate_digest(digest)
        repo = allowed_repositories.get(role, "")
        if not repo:
            raise UpdateError(f"Репозиторий образа для {role} не настроен.")
        if image_repository(request.images.get(role, repo)) != image_repository(repo):
            raise UpdateError(f"Образ {role} не совпадает с настроенным репозиторием.")
    backup_path = backend.backup()
    previous = backend.current_images()
    switched = False
    try:
        pulled = {}
        for role, digest in request.digests.items():
            repo = image_repository(allowed_repositories[role])
            backend.pull(repo, digest)
            pulled[role] = f"{repo}@{digest}"
        backend.write_override(pulled)
        switched = True
        backend.recreate()
        if not backend.healthy():
            raise UpdateError("Проверка здоровья после обновления не прошла.")
        return ApplyResult(
            status="applied",
            backup_path=backup_path,
            previous_images=previous,
            message="Обновление применено, проверка здоровья пройдена.",
        )
    except Exception as exc:
        if not switched:
            return ApplyResult(
                status="failed",
                backup_path=backup_path,
                previous_images=previous,
                message=str(exc),
                rolled_back=False,
            )
        try:
            backend.restore(backup_path)
            backend.write_override(previous)
            backend.recreate()
            restored_ok = backend.healthy()
        except Exception as rollback_exc:
            return ApplyResult(
                status="rollback_failed",
                backup_path=backup_path,
                previous_images=previous,
                message=f"{exc}; откат не завершён: {rollback_exc}",
                rolled_back=False,
            )
        return ApplyResult(
            status="rolled_back" if restored_ok else "rollback_unhealthy",
            backup_path=backup_path,
            previous_images=previous,
            message=str(exc),
            rolled_back=True,
        )
