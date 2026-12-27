"""End-to-end test of the scan engine using an injected ASGI client."""

from __future__ import annotations

from app.scanner.engine import run_scan

BASE_URL = "http://testserver"


async def test_run_scan_returns_report(client):
    report = await run_scan(BASE_URL, client=client)
    assert report["target_url"] == BASE_URL
    assert report["status"] == "completed"
    assert isinstance(report["endpoints_tested"], int)
    assert isinstance(report["vulnerabilities"], list)
    assert isinstance(report["errors"], list)
    # At least one vulnerability should be detected on the test app.
    assert len(report["vulnerabilities"]) >= 1
    for v in report["vulnerabilities"]:
        assert set(v.keys()) >= {
            "endpoint",
            "method",
            "vuln_type",
            "severity",
            "payload_used",
            "description",
        }
        assert v["severity"] in {"low", "medium", "high", "critical"}
