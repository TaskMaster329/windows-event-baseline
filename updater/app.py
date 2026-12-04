"""Privileged update agent. The API only POSTs an allowlisted apply request.

Allowed operations:
- pg_dump backup
- docker pull by digest for configured repositories
- rewrite compose override for api/frontend
- docker compose up for api/frontend/nginx
- health check
- restore dump + previous images on failure
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

# Import shared planning helpers from the backend package when available,
# otherwise keep a tiny local copy of the apply contract.
try:
    from app.services.update_plan import ApplyRequest, UpdateBackend, UpdateError, apply_update, image_repository, validate_digest
except Exception:  # pragma: no cover - standalone container path
    import sys

    sys.path.append("/backend")
    from app.services.update_plan import ApplyRequest, UpdateBackend, UpdateError, apply_update, image_repository, validate_digest

APP = FastAPI(title="WEBA Updater", version="1.0.0")
TOKEN = os.getenv("UPDATER_TOKEN", "")
COMPOSE_DIR = Path(os.getenv("COMPOSE_DIR", "/compose"))
BACKUP_DIR = Path(os.getenv("BACKUP_DIR", "/backups"))
DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
POSTGRES_SERVICE = os.getenv("POSTGRES_SERVICE", "postgres")
POSTGRES_USER = os.getenv("POSTGRES_USER", "weba")
POSTGRES_DB = os.getenv("POSTGRES_DB", "weba")
API_IMAGE = os.getenv("API_IMAGE", "weba-api")
FRONTEND_IMAGE = os.getenv("FRONTEND_IMAGE", "weba-frontend")
HEALTH_URL = os.getenv("HEALTH_URL", "http://api:8000/api/health")
OVERRIDE_FILE = COMPOSE_DIR / "docker-compose.override.yml"


class ApplyBody(BaseModel):
    version: str
    images: dict[str, str] = Field(default_factory=dict)
    digests: dict[str, str]


def require_token(authorization: str | None = Header(default=None)) -> None:
    if not TOKEN:
        raise HTTPException(500, "UPDATER_TOKEN не настроен")
    if not authorization or authorization != f"Bearer {TOKEN}":
        raise HTTPException(401, "Не авторизован")


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(COMPOSE_DIR), check=check, capture_output=True, text=True)


class DockerComposeBackend(UpdateBackend):
    def backup(self) -> str:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dump = BACKUP_DIR / f"pg_{stamp}.sql"
        meta = BACKUP_DIR / f"pg_{stamp}.meta.json"
        result = run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                POSTGRES_SERVICE,
                "pg_dump",
                "-U",
                POSTGRES_USER,
                POSTGRES_DB,
            ]
        )
        dump.write_text(result.stdout, encoding="utf-8")
        meta.write_text(
            json.dumps({"created_at": stamp, "images": self.current_images()}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        # Keep a lightweight copy of uploaded CSV metadata path list.
        uploads = DATA_DIR / "uploads"
        inventory = []
        if uploads.exists():
            inventory = [str(path.relative_to(DATA_DIR)) for path in uploads.rglob("*") if path.is_file()]
        (BACKUP_DIR / f"files_{stamp}.json").write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")
        return str(dump)

    def current_images(self) -> dict[str, str]:
        images = {}
        for service, fallback in (("api", API_IMAGE), ("frontend", FRONTEND_IMAGE)):
            result = run(["docker", "compose", "images", "-q", service], check=False)
            image_id = (result.stdout or "").strip().splitlines()
            if image_id:
                inspect = run(["docker", "image", "inspect", image_id[0], "--format", "{{index .RepoDigests 0}}"], check=False)
                digest = (inspect.stdout or "").strip()
                images[service] = digest or fallback
            else:
                images[service] = fallback
        return images

    def pull(self, repository: str, digest: str) -> None:
        validate_digest(digest)
        ref = f"{image_repository(repository)}@{digest}"
        run(["docker", "pull", ref])

    def write_override(self, images: dict[str, str]) -> None:
        lines = ["services:"]
        for service, image in images.items():
            if service not in {"api", "frontend"}:
                raise UpdateError(f"Сервис {service} не разрешён для обновления")
            lines.append(f"  {service}:")
            lines.append(f"    image: {image}")
        OVERRIDE_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def recreate(self) -> None:
        run(["docker", "compose", "up", "-d", "--no-deps", "api", "frontend", "nginx"])

    def healthy(self) -> bool:
        import urllib.request

        deadline = time.time() + 120
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(HEALTH_URL, timeout=5) as response:
                    if response.status == 200:
                        return True
            except Exception:
                time.sleep(3)
        return False

    def restore(self, backup_path: str) -> None:
        dump = Path(backup_path)
        if not dump.exists():
            raise UpdateError("Файл резервной копии не найден")
        run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                POSTGRES_SERVICE,
                "psql",
                "-U",
                POSTGRES_USER,
                "-d",
                POSTGRES_DB,
                "-c",
                "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
            ]
        )
        proc = subprocess.run(
            ["docker", "compose", "exec", "-T", POSTGRES_SERVICE, "psql", "-U", POSTGRES_USER, "-d", POSTGRES_DB],
            cwd=str(COMPOSE_DIR),
            input=dump.read_text(encoding="utf-8"),
            text=True,
            capture_output=True,
            check=True,
        )
        _ = proc


@APP.get("/health")
def health() -> dict:
    return {"status": "ok"}


@APP.post("/apply")
def apply(body: ApplyBody, _: None = Depends(require_token)) -> dict:
    request = ApplyRequest(version=body.version, images=body.images, digests=body.digests)
    allowed = {"api": API_IMAGE, "frontend": FRONTEND_IMAGE}
    try:
        result = apply_update(DockerComposeBackend(), request, allowed)
    except UpdateError as exc:
        raise HTTPException(400, str(exc)) from exc
    payload = {
        "status": result.status,
        "backup_path": result.backup_path,
        "previous_images": result.previous_images,
        "message": result.message,
        "rolled_back": result.rolled_back,
    }
    if result.status != "applied":
        raise HTTPException(status_code=500, detail=payload)
    return payload
