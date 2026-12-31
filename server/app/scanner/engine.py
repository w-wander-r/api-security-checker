import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit
from app.core.database import AsyncSessionLocal
from app.models.scan import Scan
from app.schemas.scan import ScanCreate
from app.scanner import spec as openapi
from app.scanner.checks import CHECKS
from app.scanner.http import SafeClient

async def fetch_spec(client, req: ScanCreate) -> dict:
    if req.spec:
        return openapi.load(req.spec)
    base = req.target_url.rstrip("/")
    for url in [req.spec_url] if req.spec_url else [base + p for p in openapi.DISCOVERY]:
        r = await client.request("GET", url, headers=req.auth_headers)
        if r and r.ok:
            try:
                return openapi.load(r.text)
            except Exception:
                continue
    raise ValueError("No OpenAPI spec found; provide spec_url or spec")

async def run_scan(scan_id: int, req: ScanCreate):
    client = SafeClient()
    async with AsyncSessionLocal() as db:
        scan = await db.get(Scan, scan_id)
        scan.status = "running"
        await db.commit()
        try:
            doc = await fetch_spec(client, req)
            endpoints = openapi.parse(doc)
            scan.endpoints_total = len(endpoints)
            p = urlsplit(req.target_url)
            base = f"{p.scheme}://{p.netloc}" + (p.path.rstrip("/") or openapi.base_path(doc))
            for ep in endpoints:
                if ep.method != "GET" and not req.allow_writes:
                    continue
                for check in CHECKS:
                    try:
                        scan.vulnerabilities.extend(await check(client, base, ep, req))
                    except Exception:
                        logging.exception("%s failed on %s", check.__name__, ep.path)
                scan.requests_sent = client.sent
                await db.commit()  # partial results are visible while polling
            scan.status = "completed"
            if client.sent >= client_limit():
                scan.error = "Request limit reached; results are partial"
        except Exception as e:
            logging.exception("scan %s failed", scan_id)
            scan.status, scan.error = "failed", str(e)[:500]
        finally:
            scan.requests_sent = client.sent
            scan.finished_at = datetime.now(timezone.utc)
            await db.commit()
            await client.close()

def client_limit() -> int:
    from app.core.config import settings
    return settings.SCAN_MAX_REQUESTS
