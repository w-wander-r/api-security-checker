import json, re, uuid
from dataclasses import replace
from urllib.parse import quote
from app.models.scan import Vulnerability, Severity
from app.scanner.http import SafeClient
from app.scanner.spec import Endpoint

SQL_ERRORS = re.compile(
    r"SQL syntax|SQLSTATE|syntax error at or near|unterminated quoted string|"
    r"SQLite3?::|SQLITE_ERROR|ORA-\d{5}|Unclosed quotation mark|SequelizeDatabaseError", re.I)
# Top-level keys that mean "failed" even when the status is 2xx
ERROR_KEYS = {"error", "errors"}
PROBE_FIELDS = ("role", "account_type", "owner_id")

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

def parse_json(r):
    try:
        return json.loads(r.text)
    except ValueError:
        return None

def succeeded(r) -> bool:
    if not (r and r.ok):
        return False
    data = parse_json(r)
    if isinstance(data, dict):
        if data.get("success") is False or any(data.get(k) for k in ERROR_KEYS):
            return False
    return True

def shape(r):
    """Structure of a response, ignoring values such as timestamps and counters."""
    def walk(v):
        if isinstance(v, dict):
            return {k: walk(x) for k, x in sorted(v.items())}
        if isinstance(v, list):
            return [walk(v[0])] if v else []
        return type(v).__name__
    data = parse_json(r)
    return r.text if data is None else walk(data)

def values_of(data, key):
    """All values stored under `key`, at any depth."""
    if isinstance(data, dict):
        for k, v in data.items():
            if k == key:
                yield v
            yield from values_of(v, key)
    elif isinstance(data, list):
        for item in data:
            yield from values_of(item, key)

async def missing_auth(c, base, ep, ctx):
    if not ep.secured:
        return []
    anon = await send(c, base, ep, {})
    if not succeeded(anon):
        return []
    severity, confidence = Severity.HIGH, "tentative"
    note = "No authenticated response to compare with."
    if ctx.auth_headers:
        authed = await send(c, base, ep, ctx.auth_headers)
        if succeeded(authed):
            if shape(anon) == shape(authed):
                confidence = "firm"
                note = "Anonymous and authenticated responses have the same structure."
            else:
                severity = Severity.MEDIUM
                note = "Anonymous response differs; it may be an intentional public view."
    return [finding(ep, "MissingAuth", severity, confidence, None,
                    f"Spec requires auth, but a request without credentials succeeded. {note}")]

def db_error(r) -> bool:
    return bool(r and SQL_ERRORS.search(r.text))

async def sqli(c, base, ep, ctx):
    out = []
    for p in ep.params:
        if p["type"] != "string":
            continue
        v, name, h = str(p["value"]), p["name"], ctx.auth_headers

        async def probe(suffix):
            return await send(c, base, ep, h, {name: v + suffix})

        normal = await probe("")
        if not normal or db_error(normal):
            continue
        broken = await probe("'")
        if db_error(broken):
            again = await probe("'")     # is it reproducible?
            escaped = await probe("''")  # a balanced quote should remove the error
            if not db_error(again):
                continue
            proven = (normal.ok and broken.status >= 500 and escaped is not None
                      and escaped.ok and not db_error(escaped))
            out.append(finding(
                ep, "SQLi", Severity.CRITICAL if proven else Severity.HIGH,
                "certain" if proven else "tentative", f"{name}={v}'",
                "A single quote causes a database error and an escaped quote does not." if proven
                else "Database error text after a quote, without a clean control. Verify manually."))
            continue
        if not succeeded(normal):
            continue
        # Boolean pair with AND: cannot widen the result set the way OR 1=1 does.
        t, f = "' AND '1'='1", "' AND '1'='2"
        yes, no = await probe(t), await probe(f)
        if not (yes and no and yes.text == normal.text and no.text != normal.text and no.ok):
            continue
        # Repeat, so that changing content or rate limiting is not read as injection.
        yes2, no2 = await probe(t), await probe(f)
        if yes2 and no2 and yes2.text == yes.text and no2.text == no.text:
            out.append(finding(ep, "SQLi", Severity.HIGH, "firm", f"{name}={v}{f}",
                               "True and false conditions give different, repeatable responses."))
    return out

async def idor(c, base, ep, ctx):
    ids = [p for p in ep.params if p["in"] == "path" and p["name"].lower().endswith("id")]
    if ep.method != "GET" or not ids or not ctx.auth_headers:
        return []
    name, hits, bodies = ids[0]["name"], [], []
    two = bool(ctx.second_auth_headers)
    for i in (1, 2, 3):
        a = await send(c, base, ep, ctx.auth_headers, {name: i})
        if not succeeded(a):
            continue
        anon = await send(c, base, ep, {}, {name: i})
        if succeeded(anon):
            continue  # public object; missing_auth covers endpoints that should be private
        if two:
            b = await send(c, base, ep, ctx.second_auth_headers, {name: i})
            if not (succeeded(b) and a.text == b.text):
                continue
        hits.append(i)
        bodies.append(a.text)
    # The same body for every ID means the ID is ignored (e.g. "my profile").
    if not hits or (len(hits) > 1 and len(set(bodies)) == 1):
        return []
    return [finding(ep, "IDOR", Severity.HIGH if two else Severity.INFO, "tentative",
                    f"{name}={hits}",
                    "Two users read the same private object. Confirm it is not meant to be shared."
                    if two else "Sequential IDs are readable. Supply a second user to test ownership.")]

async def mass_assignment(c, base, ep, ctx):
    if not ctx.allow_writes or ep.method == "GET" or not isinstance(ep.body, dict):
        return []
    marker = "scan-" + uuid.uuid4().hex[:8]
    extra = {k: marker for k in PROBE_FIELDS if k not in ep.body}
    if not extra:
        return []
    r = await send(c, base, ep, ctx.auth_headers, body={**ep.body, **extra})
    if not succeeded(r):
        return []
    echoed = [k for k in extra if marker in values_of(parse_json(r), k)]

    read = await send(c, base, replace(ep, method="GET", body=None), ctx.auth_headers)
    data = parse_json(read) if succeeded(read) else None
    stored = [k for k in extra if marker in values_of(data, k)]
    if stored:
        return [finding(ep, "MassAssignment", Severity.HIGH, "firm",
                        json.dumps({k: marker for k in stored}),
                        "Undocumented fields were stored: a follow-up GET returns them.")]
    # For PUT/PATCH the GET shows the same resource, so other values mean "not stored".
    if ep.method in ("PUT", "PATCH"):
        echoed = [k for k in echoed if not list(values_of(data, k))]
    if not echoed:
        return []
    return [finding(ep, "MassAssignment", Severity.MEDIUM, "tentative",
                    json.dumps({k: marker for k in echoed}),
                    "Undocumented fields were echoed back, but storage could not be confirmed.")]

CHECKS = [missing_auth, sqli, idor, mass_assignment]