"""Test fixtures: a small FastAPI app with intentional security holes, plus an
httpx client that talks to it through ASGI (no real network, no real server)."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
import pytest
from httpx import ASGITransport, AsyncClient


@pytest.fixture
def app() -> FastAPI:
    app = FastAPI()

    @app.get("/public")
    async def public():
        return {"ok": True}

    @app.get("/private")
    async def private():
        return {"data": "secret"}

    @app.put("/user")
    async def put_user(request: Request):
        body = await request.json()
        return {"received": body}

    @app.get("/search")
    async def search(q: str = ""):
        if "'" in q:
            return PlainTextResponse("sql syntax error near 'q'", status_code=500)
        return {"results": []}

    @app.get("/api")
    async def api():
        return {"version": 1}

    @app.get("/users")
    async def users():
        return [{"id": 1}]

    @app.get("/items/{item_id}")
    async def items(item_id: int):
        return {"id": item_id, "name": "widget"}

    return app


@pytest.fixture
async def client(app: FastAPI):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c
