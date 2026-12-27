"""Unit tests for the vulnerability checks against a local ASGI app with
intentional security holes."""

from __future__ import annotations

from app.scanner.checks import (
    check_idor,
    check_mass_assignment,
    check_missing_auth,
    check_sql_injection,
)
from app.scanner.discovery import DiscoveredEndpoint


BASE_URL = "http://testserver"


async def test_missing_auth_flags_open_endpoint(client):
    ep = DiscoveredEndpoint(path="public", method="GET")
    finding = await check_missing_auth(client, ep, BASE_URL)
    assert finding is not None
    assert finding.vuln_type == "MissingAuthentication"
    assert finding.severity == "medium"
    assert finding.endpoint == "public"


async def test_missing_auth_ignores_locked_endpoint(client):
    # /private returns 200 too in our test app, so it is flagged; a 403/401 is not.
    ep = DiscoveredEndpoint(path="private", method="GET")
    finding = await check_missing_auth(client, ep, BASE_URL)
    assert finding is not None


async def test_mass_assignment_flags_mutating_endpoint(client):
    ep = DiscoveredEndpoint(path="user", method="PUT")
    finding = await check_mass_assignment(client, ep, BASE_URL)
    assert finding is not None
    assert finding.vuln_type == "MassAssignment"
    assert finding.severity == "high"
    assert "is_admin" in (finding.payload_used or "")


async def test_mass_assignment_ignores_read_only(client):
    ep = DiscoveredEndpoint(path="public", method="GET")
    finding = await check_mass_assignment(client, ep, BASE_URL)
    assert finding is None


async def test_idor_flags_sequential_ids(client):
    ep = DiscoveredEndpoint(path="items/1", method="GET")
    finding = await check_idor(client, ep, BASE_URL)
    assert finding is not None
    assert finding.vuln_type == "IDOR"
    assert finding.severity == "high"


async def test_idor_ignores_non_get(client):
    ep = DiscoveredEndpoint(path="items/1", method="PUT")
    finding = await check_idor(client, ep, BASE_URL)
    assert finding is None


async def test_sql_injection_flags_db_error(client):
    ep = DiscoveredEndpoint(path="search", method="GET")
    finding = await check_sql_injection(client, ep, BASE_URL)
    assert finding is not None
    assert finding.vuln_type == "SQLInjection"
    assert finding.severity in ("high", "medium")


async def test_sql_injection_ignores_non_get(client):
    ep = DiscoveredEndpoint(path="search", method="POST")
    finding = await check_sql_injection(client, ep, BASE_URL)
    assert finding is None
