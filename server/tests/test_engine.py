import json
import pytest
from app.core.database import AsyncSessionLocal
from app.models.scan import Scan
from app.schemas.scan import ScanCreate
from app.scanner import engine
from app.scanner.http import Resp

TARGET = "http://localhost:3000"
SPEC = json.dumps({"paths": {
    "/stats": {"get": {"security": [{"b": []}]}},
    "/items": {"post": {}},
}})

class FakeClient:
    def __init__(self):
        self.sent = 0
    async def request(self, method, url, **kw):
        self.sent += 1
        if url.endswith("/openapi.json"):
            return Resp(200, SPEC)
        return Resp(200, '{"n": 1}')
    async def close(self):
        pass

async def scan_with(monkeypatch, **kw):
    monkeypatch.setattr(engine, "SafeClient", FakeClient)
    async with AsyncSessionLocal() as db:
        scan = Scan(target_url=TARGET)
        db.add(scan)
        await db.commit()
    await engine.run_scan(scan.id, ScanCreate(target_url=TARGET, **kw))
    async with AsyncSessionLocal() as db:
        return await db.get(Scan, scan.id)

async def test_discovers_spec_and_stores_findings(db_tables, monkeypatch):
    scan = await scan_with(monkeypatch)
    assert (scan.status, scan.endpoints_total) == ("completed", 2)
    assert [v.vuln_type for v in scan.vulnerabilities] == ["MissingAuth"]

async def test_bad_spec_marks_scan_failed(db_tables, monkeypatch):
    scan = await scan_with(monkeypatch, spec="nonsense")
    assert scan.status == "failed" and scan.finished_at

async def test_no_spec_found():
    class Empty(FakeClient):
        async def request(self, *a, **kw):
            return None
    with pytest.raises(ValueError):
        await engine.fetch_spec(Empty(), ScanCreate(target_url=TARGET))
