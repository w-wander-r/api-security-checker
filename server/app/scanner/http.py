import asyncio, ipaddress, socket
from dataclasses import dataclass
from urllib.parse import urlsplit
import httpx
from app.core.config import settings

MAX_BODY = 1_000_000

class TargetNotAllowed(ValueError):
    pass

async def check_target(url: str) -> None:
    """Blocks SSRF: the scanner must only reach approved hosts"""
    p = urlsplit(url)
    allowed = {h.strip().lower() for h in settings.SCAN_ALLOWED_HOSTS.split(",")}
    if p.scheme not in ("http", "https") or p.netloc.lower() not in allowed:
        raise TargetNotAllowed(f"Target not in SCAN_ALLOWED_HOSTS: {p.netloc}")
    infos = await asyncio.get_running_loop().getaddrinfo(p.hostname, None, type=socket.SOCK_STREAM)
    if any(ipaddress.ip_address(i[4][0]).is_link_local for i in infos):
        raise TargetNotAllowed("Link-local / cloud metadata addresses are blocked")

@dataclass
class Resp:
    status: int
    text: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

class SafeClient:
    """Rate limited, size capped, no redirects, never raises on network errors."""
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=settings.SCAN_TIMEOUT, follow_redirects=False)
        self.sent = 0

    async def request(self, method: str, url: str, **kw) -> Resp | None:
        await check_target(url)
        for attempt in range(3):
            if self.sent >= settings.SCAN_MAX_REQUESTS:
                return None
            await asyncio.sleep(1 / settings.SCAN_RPS)
            self.sent += 1
            try:
                async with self.client.stream(method, url, **kw) as r:
                    body = b""
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > MAX_BODY:
                            break
            except httpx.HTTPError:
                return None
            if r.status_code != 429:
                return Resp(r.status_code, body.decode("utf-8", "replace"))
            await asyncio.sleep(2 ** attempt)
        return None

    async def close(self):
        await self.client.aclose()
