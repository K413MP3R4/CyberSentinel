import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import init_db

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    # Re-import settings with patched env
    import app.config as cfg
    cfg.get_settings.cache_clear()
    import app.database as db_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    engine = create_engine(str(db_path.as_uri()).replace("file://", "sqlite:///"), connect_args={"check_same_thread": False})
    db_mod.engine = engine
    db_mod.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    init_db()
    yield
    cfg.get_settings.cache_clear()


def test_health():
    r = client.get("/health/")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_get_alerts_empty():
    r = client.get("/alerts/")
    assert r.status_code == 200
    assert r.json() == []


def test_stats_empty():
    r = client.get("/stats/")
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 0


def test_get_alert_not_found():
    r = client.get("/alerts/999")
    assert r.status_code == 404


def test_analyze_and_get_alerts():
    r = client.post("/alerts/analyze")
    assert r.status_code == 200
    data = r.json()
    assert data["analyzed"] is True
    assert data["alerts_created"] >= 0
