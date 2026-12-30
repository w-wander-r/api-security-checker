import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.routers import scans

@pytest.fixture
def api(db_tables, monkeypatch):
    async def no_scan(*args):  # the engine has its own tests
        pass
    monkeypatch.setattr(scans, "run_scan", no_scan)
    with TestClient(app) as client:
        yield client

def test_create_and_read_scan(api):
    created = api.post("/api/v1/scans/", json={"target_url": "http://localhost:3000"})
    assert created.status_code == 202
    scan_id = created.json()["id"]
    assert api.get(f"/api/v1/scans/{scan_id}").json()["status"] == "pending"
    assert [s["id"] for s in api.get("/api/v1/scans/").json()] == [scan_id]

def test_credentials_are_not_returned(api):
    r = api.post("/api/v1/scans/", json={"target_url": "http://localhost:3000",
                                         "auth_headers": {"Authorization": "Bearer secret"}})
    assert "secret" not in r.text

@pytest.mark.parametrize("body, status", [
    ({"target_url": "http://example.com"}, 400),
    ({"target_url": "http://localhost:3000", "spec_url": "http://example.com/s"}, 400),
    ({"target_url": "http://localhost:3000", "spec": "x", "spec_url": "y"}, 422),
])
def test_rejects_bad_input(api, body, status):
    assert api.post("/api/v1/scans/", json=body).status_code == status

def test_unknown_scan_and_root(api):
    assert api.get("/api/v1/scans/999").status_code == 404
    assert api.get("/").status_code == 200
