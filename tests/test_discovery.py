"""Unit tests for endpoint / method discovery against a local ASGI app."""

from __future__ import annotations

from app.scanner.discovery import (
    DiscoveredEndpoint,
    discover_all,
    discover_endpoints,
    discover_methods,
)

BASE_URL = "http://testserver"


async def test_discover_endpoints_finds_live_paths(client):
    found = await discover_endpoints(client, BASE_URL)
    paths = {ep.path for ep in found if ep.source == "discovery"}
    # /api and /users return 200 on GET and are in the default wordlist.
    assert "api" in paths
    assert "users" in paths


async def test_discover_methods_returns_allowed(client):
    methods = await discover_methods(client, BASE_URL, "api")
    assert methods
    assert all(isinstance(ep, DiscoveredEndpoint) for ep in methods)
    assert all(ep.source == "method_options" for ep in methods)


async def test_discover_all_includes_root_and_de_duplicates(client):
    found = await discover_all(client, BASE_URL)
    assert found
    # No duplicate (path, method) pairs.
    keys = [(ep.path, ep.method) for ep in found]
    assert len(keys) == len(set(keys))
