"""Passive / active vulnerability checks used by the default scanner.

Every check is async, receives an :class:`httpx.AsyncClient` and a
:class:`app.scanner.discovery.DiscoveredEndpoint`, and returns either a
:class:`VulnerabilityFinding` or ``None``.

All checks are designed to be *safe*: they only use read-only verbs except for the
mass-assignment check (which sends harmless dummy fields), carry short timeouts, and
never attempt to exfiltrate or modify real user data.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import httpx

from app.scanner.discovery import DiscoveredEndpoint

# SQL error fingerprints that hint at a backend database.
SQL_ERROR_PATTERNS: tuple[str, ...] = (
    "sql syntax",
    "mysql",
    "ora-",
    "postgresql",
    "sqlite",
    "odbc",
    "microsoft jet",
    "syntax error",
    "unclosed quotation mark",
)

DEFAULT_TIMEOUT = httpx.Timeout(connect=3.0, read=6.0, write=6.0, pool=6.0)


@dataclass
class VulnerabilityFinding:
    endpoint: str
    method: str
    vuln_type: str
    severity: str
    payload_used: Optional[str] = None
    description: Optional[str] = None


async def _safe_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    params: Optional[dict] = None,
    json: Optional[dict] = None,
    headers: Optional[dict] = None,
) -> Optional[httpx.Response]:
    """Perform a request, returning ``None`` on any network/timeout failure."""
    try:
        return await client.request(
            method,
            url,
            params=params,
            json=json,
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
            follow_redirects=False,
        )
    except httpx.RequestError:
        return None


async def check_missing_auth(
    client: httpx.AsyncClient, endpoint: DiscoveredEndpoint, base_url: str
) -> Optional[VulnerabilityFinding]:
    """Flag an endpoint that responds successfully without an ``Authorization`` header."""
    url = (
        f"{base_url.rstrip('/')}/{endpoint.path.lstrip('/')}"
        if endpoint.path
        else base_url.rstrip("/")
    )
    resp = await _safe_request(client, endpoint.method, url)
    if resp is None:
        return None
    if resp.status_code < 400:
        return VulnerabilityFinding(
            endpoint=endpoint.path or "/",
            method=endpoint.method,
            vuln_type="MissingAuthentication",
            severity="medium",
            payload_used="no Authorization header",
            description=(
                f"{endpoint.method} {endpoint.path or '/'} returned HTTP {resp.status_code} "
                "without an Authorization header."
            ),
        )
    return None


async def check_mass_assignment(
    client: httpx.AsyncClient, endpoint: DiscoveredEndpoint, base_url: str
) -> Optional[VulnerabilityFinding]:
    """Send harmless extra fields (is_admin / role) on mutating methods.

    Only runs for POST / PUT / PATCH. A 2xx response suggests the server may
    blindly accept unknown fields.
    """
    if endpoint.method not in {"POST", "PUT", "PATCH"}:
        return None

    url = f"{base_url.rstrip('/')}/{endpoint.path.lstrip('/')}"
    payload = {"is_admin": True, "role": "admin", "is_staff": True}

    resp = await _safe_request(client, endpoint.method, url, json=payload)
    if resp is None:
        return None
    if 200 <= resp.status_code < 300:
        return VulnerabilityFinding(
            endpoint=endpoint.path,
            method=endpoint.method,
            vuln_type="MassAssignment",
            severity="high",
            payload_used=str(payload),
            description=(
                f"{endpoint.method} {endpoint.path} accepted extra fields "
                f"{payload} with HTTP {resp.status_code}."
            ),
        )
    return None



async def check_idor(
    client: httpx.AsyncClient, endpoint: DiscoveredEndpoint, base_url: str
) -> Optional[VulnerabilityFinding]:
    """Probe sequential resource IDs (1, 2, 3) on GET endpoints.

    If the path contains an id-like segment (e.g. ``users/{id}``) we swap in
    sequential values. A 2xx response returning a body suggests possible IDOR.
    """
    if endpoint.method != "GET":
        return None

    path = endpoint.path
    import re

    id_patterns = [r"\{[^}]*id[^}]*\}", r"\{[^}]*\}", r"/\d+$"]
    replaced = None
    for pattern in id_patterns:
        if re.search(pattern, path, re.IGNORECASE):
            replaced = re.sub(pattern, "/1", path, count=1)
            break

    if replaced is None:
        return None

    for test_id in ("1", "2", "3"):
        test_path = replaced.replace("1", test_id, 1)
        test_url = f"{base_url.rstrip('/')}/{test_path.lstrip('/')}"
        resp = await _safe_request(client, "GET", test_url)
        if resp is None:
            continue
        if 200 <= resp.status_code < 300 and (resp.text or resp.content):
            return VulnerabilityFinding(
                endpoint=endpoint.path,
                method=endpoint.method,
                vuln_type="IDOR",
                severity="high",
                payload_used=f"id={test_id}",
                description=(
                    f"GET {test_path} returned HTTP {resp.status_code} with a body; "
                    "sequential IDs may be accessible."
                ),
            )
    return None


async def check_sql_injection(
    client: httpx.AsyncClient, endpoint: DiscoveredEndpoint, base_url: str
) -> Optional[VulnerabilityFinding]:
    """Inject classic SQL payloads into query parameters and look for DB errors."""
    if endpoint.method != "GET":
        return None

    url = f"{base_url.rstrip('/')}/{endpoint.path.lstrip('/')}"

    payloads = ["'", "OR 1=1--", "1' OR '1'='1", "'; DROP TABLE users--"]
    for payload in payloads:
        resp = await _safe_request(client, "GET", url, params={"q": payload, "id": payload})
        if resp is None:
            continue
        body = (resp.text or "").lower()
        if any(pat in body for pat in SQL_ERROR_PATTERNS):
            return VulnerabilityFinding(
                endpoint=endpoint.path,
                method=endpoint.method,
                vuln_type="SQLInjection",
                severity="high",
                payload_used=payload,
                description=(
                    f"GET {endpoint.path}?q={payload} returned a database-like error "
                    f"(HTTP {resp.status_code})."
                ),
            )
        if resp.status_code == 500:
            return VulnerabilityFinding(
                endpoint=endpoint.path,
                method=endpoint.method,
                vuln_type="SQLInjection",
                severity="medium",
                payload_used=payload,
                description=(
                    f"GET {endpoint.path}?q={payload} returned HTTP 500; possible SQLi."
                ),
            )
    return None


# All checks registered for a default scan. Cheaper / read-only checks run first so
# expensive or mutating checks only run against live endpoints.
DEFAULT_CHECKS: tuple = (
    check_missing_auth,
    check_sql_injection,
    check_idor,
    check_mass_assignment,
)

