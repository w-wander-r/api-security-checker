from dataclasses import dataclass
from urllib.parse import urlsplit
import yaml

DISCOVERY = ["/openapi.json", "/swagger.json", "/v1/api-docs", "/api-docs", "/openapi.yaml", "/api/docs"]

@dataclass
class Endpoint:
    method: str
    path: str
    params: list[dict]
    body: dict | None   # sample JSON body
    secured: bool

def load(text: str) -> dict:
    doc = yaml.safe_load(text)  # also reads JSON
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise ValueError("Not an OpenAPI/Swagger document")
    return doc

def resolve(doc: dict, node, seen=frozenset()):
    """Inlines local $refs. Only refs count toward the limit, not plain nesting."""
    if isinstance(node, list):
        return [resolve(doc, n, seen) for n in node]
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if ref:
        # remote refs ignored on purpose (SSRF); a repeated ref is a cycle
        if not ref.startswith("#/") or ref in seen or len(seen) >= 8:
            return {}
        target = doc
        for part in ref[2:].split("/"):
            target = target.get(part.replace("~1", "/").replace("~0", "~"), {})
        return resolve(doc, target, seen | {ref})
    return {k: resolve(doc, v, seen) for k, v in node.items()}

def sample(schema: dict):
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    if "properties" in schema:
        return {k: sample(v) for k, v in schema["properties"].items()}
    return {"integer": 1, "number": 1, "boolean": True, "array": [], "object": {}}.get(
        schema.get("type"), "test")

def base_path(doc: dict) -> str:
    # Only the path is used; the spec must not redirect the scan to another host.
    if "basePath" in doc:
        return doc["basePath"].rstrip("/")
    servers = doc.get("servers") or [{}]
    return urlsplit(servers[0].get("url", "")).path.rstrip("/")

def parse(doc: dict) -> list[Endpoint]:
    out = []
    for path, item in doc["paths"].items():
        item = resolve(doc, item)
        for method, op in item.items():
            if method not in ("get", "post", "put", "patch") or op.get("x-scanner-skip"):
                continue
            merged = {(p.get("in"), p.get("name")): p
                      for p in item.get("parameters", []) + op.get("parameters", [])}
            params, body = [], None
            for p in merged.values():
                schema = p.get("schema") or p
                if p.get("in") == "body":
                    body = sample(schema)
                elif p.get("in") in ("path", "query"):
                    value = p.get("example", sample(schema))
                    params.append({"name": p["name"], "in": p["in"], "value": value,
                                   "type": schema.get("type", "string")})
            content = op.get("requestBody", {}).get("content", {}).get("application/json")
            if content:
                body = content.get("example") or sample(content.get("schema", {}))
            security = op.get("security", doc.get("security")) or []
            secured = bool(security) and all(security)
            out.append(Endpoint(method.upper(), path, params, body, secured))
    return out