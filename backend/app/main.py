"""FastAPI entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import get_settings
from app.database import SessionLocal, get_engine
from app.services.seed import seed_database
from app.services.storage import backup_root, data_root


def run_migrations() -> None:
    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parents[1]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", get_settings().database_url)
    command.upgrade(cfg, "head")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    logging.basicConfig(level=settings.log_level)
    log = logging.getLogger("weba.startup")
    data_root()
    backup_root()
    try:
        run_migrations()
    except Exception:
        log.exception("Database migrations failed — API will not become healthy until fixed")
        raise
    db = SessionLocal()
    try:
        seed_database(db)
    except Exception:
        log.exception("Database seed/bootstrap failed")
        raise
    finally:
        db.close()
    yield


app = FastAPI(
    title="Windows Event Baseline Compliance Analyzer",
    version=get_settings().app_version,
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router, prefix="/api")


@app.get("/")
def root() -> dict:
    return {"name": "Windows Event Baseline Compliance Analyzer", "version": get_settings().app_version}
