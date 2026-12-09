"""Integration test: needs a real Postgres with schema.sql + the non-superuser role (see README).
Skipped unless TEST_DATABASE_URL is set."""
import os, pytest
pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")


@pytest.fixture()
def client(monkeypatch):
    from app import config, db
    monkeypatch.setattr(config.settings, "database_url", os.environ["TEST_DATABASE_URL"])
    monkeypatch.setattr(db, "_pool", None)
    from fastapi.testclient import TestClient
    from app.main import app
    from app import security
    security._hits.clear()
    return TestClient(app)


def signup(c):
    tok = c.post("/auth/anon").json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert c.post("/consent", json={"purpose": "reporting", "notice_version": "t", "granted": True}, headers=h).status_code == 200
    return h


def test_report_flow_rls_and_delete(client):
    from app import db
    a, b = signup(client), signup(client)
    assert client.post("/report", json={"target_type": "phone", "target": "9000000001"}, headers=a).json()["independent_reports"] == 1
    # same user again: still 1 (independent reporters only)
    assert client.post("/report", json={"target_type": "phone", "target": "+91 9000000001"}, headers=a).json()["independent_reports"] == 1
    assert client.post("/report", json={"target_type": "phone", "target": "9000000001"}, headers=b).json()["independent_reports"] == 2
    # raw value never stored
    with db.get_pool().connection() as conn:
        conn.execute("SELECT set_config('app.user_id', '', true)")
        assert conn.execute("SELECT count(*) FROM reports").fetchone()[0] == 0  # RLS: no user context sees nothing
    assert client.delete("/me", headers=a).json()["status"] == "deleted"
    assert client.post("/report", json={"target_type": "phone", "target": "9000000001"}, headers=b).json()["independent_reports"] == 1


def test_report_needs_consent(client):
    tok = client.post("/auth/anon").json()["token"]
    assert client.post("/report", json={"target_type": "link", "target": "evil.example.top"}, headers={"Authorization": f"Bearer {tok}"}).status_code == 403
