"""Scan engine for default (unsubscribed) users.

Given a base URL it:

1. Discovers candidate endpoints via directory brute-forcing.
2. Discovers allowed HTTP methods per endpoint via OPTIONS / probing.
3. Runs the configured vulnerability checks against every discovered endpoint.
4. Returns a plain dict report ready to be persisted and returned as JSON.
"""

from __future__ import annotations

import asyncio
from typing import Optional

import httpx

from app.scanner.checks import DEFAULT_CHECKS, VulnerabilityFinding
from app.scanner.discovery import (
    DEFAULT_TIMEOUT,
    DiscoveredEndpoint,
    discover_all,
)

_MAX_CONCURRENT = 8


def _finding_to_dict(finding: VulnerabilityFinding) -> dict:
    return {
        "endpoint": finding.endpoint,
        "method": finding.method,
        "vuln_type": finding.vuln_type,
        "severity": finding.severity,
        "payload_used": finding.payload_used,
        "description": finding.description,
    }


async def run_scan(
    base_url: str,
    *,
    wordlist: Optional[list[str]] = None,
    checks: Optional[tuple] = None,
    client: Optional[httpx.AsyncClient] = None,
) -> dict:
    """Run discovery + vulnerability checks against *base_url*.

    Returns a dict with::

        {
            "target_url": str,
            "status": "completed" | "failed",
            "endpoints_tested": int,
            "vulnerabilities": [ {...} ],
            "errors": [ {...} ],
        }
    """
    check_list = list(checks or DEFAULT_CHECKS)
    findings: list[VulnerabilityFinding] = []
    errors: list[dict] = []

    _owns_client = client is None
    if _owns_client:
        client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)

    try:
        try:
            endpoints = await discover_all(client, base_url)
        except Exception as exc:  # pragma: no cover - defensive
            endpoints = []
            errors.append(
                {"stage": "discovery", "error": f"discovery failed: {exc!s}"}
            )

        # De-duplicate by (path, method) so we don't re-check the same endpoint.
        seen: set[tuple[str, str]] = set()
        unique_endpoints: list[DiscoveredEndpoint] = []
        for ep in endpoints:
            key = (ep.path, ep.method)
            if key in seen:
                continue
            seen.add(key)
            unique_endpoints.append(ep)

        sem = asyncio.Semaphore(_MAX_CONCURRENT)

        async def run_checks_for(ep: DiscoveredEndpoint) -> None:
            async with sem:
                for check_fn in check_list:
                    try:
                        finding = await check_fn(client, ep, base_url)
                    except Exception as exc:  # never let one check kill the scan
                        errors.append(
                            {
                                "endpoint": ep.path,
                                "method": ep.method,
                                "check": check_fn.__name__,
                                "error": str(exc),
                            }
                        )
                        continue
                    if finding is not None:
                        findings.append(finding)

        if unique_endpoints:
            await asyncio.gather(
                *[run_checks_for(ep) for ep in unique_endpoints],
                return_exceptions=True,
            )
    finally:
        if _owns_client:
            await client.aclose()

    return {
        "target_url": base_url,
        "status": "completed",
        "endpoints_tested": len(unique_endpoints),
        "vulnerabilities": [_finding_to_dict(f) for f in findings],
        "errors": errors,
    }
