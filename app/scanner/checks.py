import json, re, uuid
from urllib.parse import quote
from app.models.scan import Vulnerability, Severity
from app.scanner.http import SafeClient
from app.scanner.spec import Endpoint

SQL_ERRORS = re.compile(
    r"SQL syntax|SQLSTATE|syntax error at or near|unterminated quoted string|"
    r"SQLite3?::|SQLITE_ERROR|ORA-\d{5}|Unclosed quotation mark|SequelizeDatabaseError", re.I)

def finding(ep, kind, severity, confidence, payload, description):
    return Vulnerability(endpoint=ep.path, method=ep.method, vuln_type=kind, severity=severity,
                         confidence=confidence, payload_used=payload, description=description)

async def send(c: SafeClient, base: str, ep: Endpoint, headers, override=None, body=None):
    override = override or {}
    path, query = ep.path, {}
    for p in ep.params:
        value = override.get(p["name"], p["value"])
        if p["in"] == "path":
            path = path.replace("{%s}" % p["name"], quote(str(value), safe=""))
        else:
            query[p["name"]] = value
    return await c.request(ep.method, base + path, params=query, headers=headers,
                           json=body if body is not None else ep.body)

async def missing_auth(c, base, ep, ctx):
    if not ep.secured:
        return []
    r = await send(c, base, ep, {})
    if r and r.ok:
        return [finding(ep, "MissingAuth", Severity.HIGH, "firm", None,
                        "Spec requires auth, but a request without credentials succeeded.")]
    return []

async def sqli(c, base, ep, ctx):
    out = []
    for p in ep.params:
        if p["type"] != "string":
            continue
        v, name, h = str(p["value"]), p["name"], ctx.auth_headers
        normal = await send(c, base, ep, h)
        if not normal:
            continue
        broken = await send(c, base, ep, h, {name: v + "'"})
        if broken and SQL_ERRORS.search(broken.text) and not SQL_ERRORS.search(normal.text):
            out.append(finding(ep, "SQLi", Severity.CRITICAL, "certain", f"{name}={v}'",
                               "A single quote triggered a database error."))
            continue
        # Boolean pair with AND: cannot widen the result set the way OR 1=1 does.
        t, f = v + "' AND '1'='1", v + "' AND '1'='2"
        yes = await send(c, base, ep, h, {name: t})
        no = await send(c, base, ep, h, {name: f})
        if normal.ok and yes and no and yes.text == normal.text and no.text != normal.text:
            out.append(finding(ep, "SQLi", Severity.HIGH, "tentative", f"{name}={f}",
                               "True and false conditions give different responses. Verify manually."))
    return out

async def idor(c, base, ep, ctx):
    ids = [p for p in ep.params if p["in"] == "path" and p["name"].lower().endswith("id")]
    if ep.method != "GET" or not ids or not ctx.auth_headers:
        return []
    name, hits = ids[0]["name"], []
    for i in (1, 2, 3):
        a = await send(c, base, ep, ctx.auth_headers, {name: i})
        if not (a and a.ok):
            continue
        if ctx.second_auth_headers:
            b = await send(c, base, ep, ctx.second_auth_headers, {name: i})
            if b and b.ok and a.text == b.text:
                hits.append(i)
        else:
            hits.append(i)
    if not hits:
        return []
    two = bool(ctx.second_auth_headers)
    return [finding(ep, "IDOR", Severity.HIGH if two else Severity.INFO, "tentative",
                    f"{name}={hits}",
                    "Two users read the same object. Confirm it is not meant to be shared." if two
                    else "Sequential IDs are readable. Supply a second user to test ownership.")]

async def mass_assignment(c, base, ep, ctx):
    if not ctx.allow_writes or ep.method == "GET" or not isinstance(ep.body, dict):
        return []
    marker = "scan-" + uuid.uuid4().hex[:8]
    extra = {k: marker for k in ("role", "account_type", "owner_id") if k not in ep.body}
    if not extra:
        return []
    r = await send(c, base, ep, ctx.auth_headers, body={**ep.body, **extra})
    if not (r and r.ok and marker in r.text):
        return []
    try:
        json.loads(r.text)
    except ValueError:
        return []
    return [finding(ep, "MassAssignment", Severity.HIGH, "tentative", json.dumps(extra),
                    "Undocumented fields were accepted and echoed back. Check they persisted.")]

CHECKS = [missing_auth, sqli, idor, mass_assignment]
