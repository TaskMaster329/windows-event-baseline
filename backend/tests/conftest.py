import os
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

# Use a file SQLite DB so multiple connections see the same schema.
TEST_DB = Path(__file__).resolve().parent / "test_weba.sqlite3"
os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{TEST_DB.as_posix()}"
os.environ["DATA_DIR"] = str(Path(__file__).resolve().parent / "data")
os.environ["BACKUP_DIR"] = str(Path(__file__).resolve().parent / "backups")
os.environ["APP_VERSION"] = "1.0.0"
os.environ["GITHUB_REPO"] = ""
os.environ["AUTH_MODE"] = "none"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "test-only-bootstrap-password"

from app.config import get_settings
from app.database import Base, get_engine, reset_engine
from app.models import Organization
from app.services.seed import seed_database
from sqlalchemy import select


@pytest.fixture()
def db():
    get_settings.cache_clear()
    reset_engine()
    if TEST_DB.exists():
        TEST_DB.unlink()
    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = Session()
    seed_database(session)
    try:
        yield session
    finally:
        session.close()
        reset_engine()
        if TEST_DB.exists():
            TEST_DB.unlink()


@pytest.fixture()
def org_id(db):
    org = db.scalar(select(Organization).where(Organization.slug == "default"))
    assert org is not None
    return org.id
