"""Endpoint and HTTP-method discovery for default (unauthenticated) users.

Two discovery strategies are implemented:

1. Method discovery - sends an ``OPTIONS`` request to a given path and reads the
   ``Allow`` response header to learn which HTTP methods the server permits.
2. Endpoint discovery - directory brute-forcing against the base URL using a small
   embedded wordlist of common paths (similar in spirit to dirb / ffuf). A path is
   considered "discovered" when the server responds with a status code that usually
   indicates an existing resource (200, 201, 204, 301, 302, 403, 405).

All network calls are bounded by short timeouts and every failure is swallowed so a
single dead endpoint never aborts a whole scan.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import httpx

# Common paths probed during directory discovery. Kept small so default scans stay
# fast; a future version can load a larger wordlist for subscribed users.
DEFAULT_WORDLIST: list[str] = [
    "admin",
    "api",
    "api/v1",
    "api/v2",
    "assets",
    "backup",
    "config",
    "css",
    "dashboard",
    "docs",
    "files",
    "health",
    "images",
    "img",
    "js",
    "login",
    "media",
    "robots.txt",
    "sitemap.xml",
    "static",
    "swagger",
    "swagger.json",
    "swagger.yaml",
    "test",
    "uploads",
    "user",
    "users",
    "v1",
    "v2",
    "web",
    "wp-admin",
    "wp-content",
]

# Status codes that strongly suggest a resource exists at the probed path.
DISCOVERED_STATUS_CODES: frozenset[int] = frozenset(
    {200, 201, 204, 301, 302, 307, 308, 401, 403, 405}
)

DEFAULT_TIMEOUT = httpx.Timeout(connect=3.0, read=5.0, write=5.0, pool=5.0)


@dataclass
class DiscoveredEndpoint:
    """A single endpoint candidate discovered during reconnaissance."""

    path: str
    method: str
    status_code: int | None = None
    source: str = "discovery"  # 'discovery' | 'method_options'


def _normalize_base_url(base_url: str) -> str:
    """Strip a trailing slash so path joining is predictable."""
    return base_url.rstrip("/")


def _join(base_url: str, path: str) -> str:
    return f"{_normalize_base_url(base_url)}/{path.lstrip('/')}"


async def discover_methods(
    client: httpx.AsyncClient, base_url: str, path: str
) -> list[DiscoveredEndpoint]:
    """Return the allowed HTTP methods for *path* using the ``Allow`` header.

    Falls back to a small probe set (GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD)
    if the server does not advertise ``Allow`` or does not respond to OPTIONS.
    """
    url = _join(base_url, path)
    found: list[DiscoveredEndpoint] = []

    try:
        resp = await client.options(url, timeout=DEFAULT_TIMEOUT)
    except httpx.RequestError:
        resp = None

    allow_header = ""
    if resp is not None:
        allow_header = resp.headers.get("allow", "") or resp.headers.get("Allow", "")

    if allow_header:
        methods = [m.strip().upper() for m in allow_header.split(",") if m.strip()]
    else:
        methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]

    for method in methods:
        found.append(
            DiscoveredEndpoint(
                path=path,
                method=method,
                source="method_options",
            )
        )

    return found


async def discover_endpoints(
    client: httpx.AsyncClient, base_url: str, wordlist: Iterable[str] | None = None
) -> list[DiscoveredEndpoint]:
    """Directory-brute-force *base_url* and return candidate endpoints.

    A path is considered discovered when its status code is in
    :data:`DISCOVERED_STATUS_CODES`. For every discovered path we also run
    method discovery so the scanner knows which verbs to test.
    """
    words = list(wordlist or DEFAULT_WORDLIST)
    discovered: list[DiscoveredEndpoint] = []

    for word in words:
        url = _join(base_url, word)
        try:
            resp = await client.get(url, timeout=DEFAULT_TIMEOUT, follow_redirects=False)
        except httpx.RequestError:
            continue

        if resp.status_code in DISCOVERED_STATUS_CODES:
            endpoint = DiscoveredEndpoint(
                path=word,
                method="GET",
                status_code=resp.status_code,
                source="discovery",
            )
            discovered.append(endpoint)

            # Learn which methods this discovered path accepts.
            try:
                methods = await discover_methods(client, base_url, word)
                discovered.extend(methods)
            except httpx.RequestError:
                pass

    return discovered


async def discover_all(
    client: httpx.AsyncClient, base_url: str
) -> list[DiscoveredEndpoint]:
    """Run endpoint discovery then method discovery for every discovered path.

    Results are de-duplicated by ``(path, method)`` so the same endpoint is not
    reported twice (once from the initial GET probe and once from method probing).
    """
    endpoints = await discover_endpoints(client, base_url)
    # Always include the root itself so the base URL is always scanned.
    root_methods = await discover_methods(client, base_url, "")
    endpoints.extend(root_methods)

    seen: set[tuple[str, str]] = set()
    unique: list[DiscoveredEndpoint] = []
    for ep in endpoints:
        key = (ep.path, ep.method)
        if key in seen:
            continue
        seen.add(key)
        unique.append(ep)
    return unique
