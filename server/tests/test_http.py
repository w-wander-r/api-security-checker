import httpx
import pytest
from app.core.config import settings
from app.scanner import http

URL = "http://localhost:3000/x"

@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    async def instant(_):
        pass
    monkeypatch.setattr(http.asyncio, "sleep", instant)

async def client(handler):
    c = http.SafeClient()
    await c.client.aclose()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return c

@pytest.mark.parametrize("url", ["http://example.com/", "file:///etc/passwd"])
async def test_blocks_unlisted_targets(url):
    with pytest.raises(http.TargetNotAllowed):
        await http.check_target(url)

async def test_blocks_cloud_metadata(monkeypatch):
    monkeypatch.setattr(settings, "SCAN_ALLOWED_HOSTS", "169.254.169.254")
    with pytest.raises(http.TargetNotAllowed):
        await http.check_target("http://169.254.169.254/")

async def test_response():
    c = await client(lambda r: httpx.Response(200, text="ok"))
    r = await c.request("GET", URL)
    assert (r.ok, r.text, c.sent) == (True, "ok", 1)
    await c.close()

async def test_network_error_returns_none():
    def fail(request):
        raise httpx.ConnectError("down")
    c = await client(fail)
    assert await c.request("GET", URL) is None

async def test_retries_rate_limit_then_gives_up():
    c = await client(lambda r: httpx.Response(429))
    assert await c.request("GET", URL) is None
    assert c.sent == 3

async def test_request_limit(monkeypatch):
    monkeypatch.setattr(settings, "SCAN_MAX_REQUESTS", 0)
    c = await client(lambda r: httpx.Response(200))
    assert await c.request("GET", URL) is None
