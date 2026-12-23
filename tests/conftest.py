"""Pytest fixtures for isolated database, artifact storage, and FastAPI TestClient."""

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, build_engine, get_db
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Provide isolated test settings using temporary SQLite DB and temporary artifacts dir."""
    db_path = tmp_path / "test_ogs_sentinel.db"
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        APP_NAME="OGS Web Integrity Sentinel (Test)",
        ENVIRONMENT="development",
        DEV_AUTH_BYPASS=True,
        SECRET_KEY="test-secret-key-for-pytest-suite-0123456789",
        ALLOWED_INSTITUTIONAL_DOMAIN="ogs.it",
        DATABASE_URL=f"sqlite:///{db_path.as_posix()}",
        MASTER_API_KEY="test-master-api-key-12345",
        QWEN_API_KEY="",
        ARTIFACTS_DIR=artifacts_dir.as_posix(),
    )


@pytest.fixture()
def db_session(test_settings: Settings) -> Generator[Session, None, None]:
    """Provide a clean SQLAlchemy session backed by an isolated test database."""
    engine = build_engine(test_settings.DATABASE_URL)
    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(
    test_settings: Settings,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient with overridden settings and DB dependency."""
    monkeypatch.setattr("app.main.init_db", lambda: None)
    monkeypatch.setattr("app.main.SessionLocal", lambda: db_session)
    monkeypatch.setattr("app.main.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.api.v1.sites.get_settings", lambda: test_settings)
    monkeypatch.setattr("app.main.sentinel_scheduler.start", lambda: None)
    monkeypatch.setattr("app.main.sentinel_scheduler.shutdown", lambda: None)
    monkeypatch.setattr("app.api.v1.sites.sentinel_scheduler.sync_site_job", lambda site: None)
    monkeypatch.setattr("app.api.v1.sites.sentinel_scheduler.remove_site_job", lambda site_id: None)

    app = create_app()
    app.dependency_overrides[get_settings] = lambda: test_settings

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as test_client:
        yield test_client
