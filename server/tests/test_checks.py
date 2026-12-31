import asyncio, json
from types import SimpleNamespace as NS
import pytest
from app.scanner.checks import missing_auth, sqli, idor, mass_assignment
from app.scanner.spec import Endpoint, parse

A, B = {"u": "a"}, {"u": "b"}
CTX = NS(auth_headers=A, second_auth_headers=B, allow_writes=True)

def res(status, data):
    text = data if isinstance(data, str) else json.dumps(data)
    return NS(status=status, ok=200 <= status < 300, text=text)

class Fake:
    def __init__(self, handler):
        self.handler = handler
    async def request(self, method, url, params=None, headers=None, json=None):
        return self.handler(method, url, params or {}, headers or {}, json)

def run(check, ep, handler):
    found = asyncio.run(check(Fake(handler), "http://t", ep, CTX))
    return [(f.confidence, f.severity.value) for f in found]

def ep(method="GET", path="/x", params=(), body=None, secured=True):
    return Endpoint(method, path, list(params), body, secured)

Q = [{"name": "q", "in": "query", "value": "a", "type": "string"}]
ID = [{"name": "id", "in": "path", "value": 1, "type": "integer"}]

def test_missing_auth():
    e = ep()
    assert run(missing_auth, e, lambda *a: res(200, {"n": 1})) == [("firm", "high")]
    assert run(missing_auth, e, lambda *a: res(200, {"error": "login first"})) == []
    assert run(missing_auth, e, lambda m, u, p, h, j:
               res(200, {"n": 1, "email": "x"} if h else {"n": 1})) == [("tentative", "medium")]
    assert run(missing_auth, ep(secured=False), lambda *a: res(200, {})) == []

def test_sqli_error_based():
    e = ep(params=Q)
    real = lambda m, u, p, h, j: res(500, "SQLITE_ERROR") if p["q"].count("'") % 2 else res(200, [])
    waf = lambda m, u, p, h, j: res(403, "SQL syntax blocked") if "'" in p["q"] else res(200, [])
    assert run(sqli, e, real) == [("certain", "critical")]
    assert run(sqli, e, waf) == [("tentative", "high")]
    assert run(sqli, e, lambda *a: res(200, "docs: SQL syntax guide")) == []

def test_sqli_boolean_based():
    server = lambda m, u, p, h, j: res(200, [] if "'1'='2" in p["q"] else [1])
    assert run(sqli, ep(params=Q), server) == [("firm", "high")]

def test_idor():
    e = ep(path="/o/{id}", params=ID)
    obj = lambda u: res(200, {"id": u[-1]})
    assert run(idor, e, lambda m, u, p, h, j: obj(u) if h else res(401, {})) == [("tentative", "high")]
    assert run(idor, e, lambda m, u, p, h, j: obj(u)) == []  # public
    assert run(idor, e, lambda m, u, p, h, j: res(200, {"me": 1}) if h else res(401, {})) == []

def server(stores):
    db = dict.fromkeys(("role", "account_type", "owner_id"), "old")
    def handle(m, u, p, h, j):
        if m == "GET":
            return res(200, db)
        if stores:
            db.update(j)
        return res(200, {**db, **j})
    return handle

def test_mass_assignment():
    e = ep("PATCH", body={"name": "a"})
    no_get = lambda m, u, p, h, j: res(404, {}) if m == "GET" else res(200, j)
    assert run(mass_assignment, e, server(stores=True)) == [("firm", "high")]
    assert run(mass_assignment, e, server(stores=False)) == []
    assert run(mass_assignment, e, no_get) == [("tentative", "medium")]

@pytest.mark.parametrize("security, expected", [
    ([{"b": []}], True), ([{}, {"b": []}], False), ([], False)])
def test_optional_auth_is_not_secured(security, expected):
    assert parse({"paths": {"/x": {"get": {"security": security}}}})[0].secured is expected
