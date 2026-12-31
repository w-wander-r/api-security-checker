import pytest
from app.scanner import spec

DOC = """
openapi: 3.0.0
servers: [{url: "http://evil.example/api/"}]
components:
  schemas:
    User: {type: object, properties: {name: {type: string}, age: {type: integer}}}
paths:
  /users/{id}:
    parameters: [{name: id, in: path, schema: {type: integer}}]
    get: {parameters: [{name: q, in: query, example: abc}]}
    post:
      requestBody:
        content: {application/json: {schema: {$ref: "#/components/schemas/User"}}}
    delete: {}
    put: {x-scanner-skip: true}
"""

def test_parse():
    get, post = spec.parse(spec.load(DOC))  # delete and skipped put are ignored
    assert [p["name"] for p in get.params] == ["id", "q"]
    assert get.params[1]["value"] == "abc"
    assert post.body == {"name": "test", "age": 1}

def test_base_path_drops_the_host():
    assert spec.base_path(spec.load(DOC)) == "/api"
    assert spec.base_path({"basePath": "/v2/"}) == "/v2"

@pytest.mark.parametrize("text", ["just text", "openapi: 3.0.0"])
def test_load_rejects_non_openapi(text):
    with pytest.raises(ValueError):
        spec.load(text)

def test_remote_refs_are_ignored():
    assert spec.resolve({}, {"$ref": "http://evil.example/x.json"}) == {}

def test_recursive_ref_terminates():
    doc = {"components": {"Node": {"properties": {"next": {"$ref": "#/components/Node"}}}}}
    assert spec.resolve(doc, {"$ref": "#/components/Node"}) == {"properties": {"next": {}}}
