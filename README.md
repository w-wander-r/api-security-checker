# API Security Checker

**Automated AppSec testing for REST APIs.**

Feed the scanner an OpenAPI / Swagger spec (JSON or YAML) and a target base URL. It extracts every declared endpoint and method, then runs safe, active vulnerability checks against them. Results (scan metadata + findings) are stored in PostgreSQL and exposed through a JSON API, ready for a frontend or CI integration.

## What it detects (Phase 1)

| Check | What it tries |
|-------|---------------|
| Missing authentication | Calls secured endpoints without auth headers |
| Mass assignment | Sends extra fields in POST/PUT/PATCH request bodies |
| IDOR | Accesses resources with sequential IDs (1, 2, 3 ...) using a second user's credentials |
| SQL injection | Injects ` OR 1=1--` style payloads into query parameters |

Each finding records the endpoint, method, vulnerability type, severity (info/low/medium/high/critical), confidence, payload used, and a description.

## Tech stack

- **API:** FastAPI 0.115, Uvicorn
- **Database:** PostgreSQL 15 + SQLAlchemy 2.0 (async) + asyncpg; Alembic for migrations
- **HTTP client:** `httpx` wrapped in a rate-limited, SSRF-allowlisted `SafeClient` (timeouts, 1 MB body cap, no redirects, never crashes on network errors)
- **Spec parsing:** PyYAML + `$ref` resolution for OpenAPI/Swagger documents
- **Config:** pydantic-settings with `.env`

See `AGENTS.md` for the 6-week roadmap (Phase 1: core scanner → CI/CD integrations → monetization → advanced features & scale).

## Prerequisites

- Python 3.10+
- PostgreSQL (a `docker-compose.yml` is provided) or any existing Postgres instance

## Quick start

### 1. Clone and set up the virtual environment

```bash
git clone https://github.com/w-wander-r/api-security-checker.git
cd api-security-checker
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Start the database

```bash
docker-compose up -d db
```

This starts PostgreSQL 15 on `localhost:5433` with user `wander`, password `wander`, database `scanner_db`.

### 3. Configure the scanner

Create a `.env` file (it is gitignored) in the project root. The values below match the Docker Compose database:

```ini
# Database
DATABASE_URL=postgresql+asyncpg://wander:wander@localhost:5433/scanner_db
SQL_ECHO=False

# CORS (React dev UI on port 5173)
CORS_ORIGINS=http://localhost:5173

# Safety / rate limits
SCAN_ALLOWED_HOSTS=localhost:3000,127.0.0.1:3000,localhost:5173
SCAN_RPS=5
SCAN_TIMEOUT=10
SCAN_MAX_REQUESTS=1000
```

### 4. Run the API

```bash
uvicorn app.main:app --reload
```

### 5. Submit a scan

```bash
curl -X POST http://localhost:8000/api/v1/scans/ \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "http://localhost:3000",
    "spec_url": "http://localhost:3000/openapi.json",
    "auth_headers": {"Authorization": "Bearer <token-A>"},
    "second_auth_headers": {"Authorization": "Bearer <token-B>"},
    "allow_writes": false
  }'
```

Response (HTTP 202):

```json
{
  "id": 1,
  "target_url": "http://localhost:3000",
  "status": "pending",
  "endpoints_total": 0,
  "requests_sent": 0,
  "created_at": "...",
  "finished_at": null,
  "vulnerabilities": []
}
```

The scan runs in the background. Poll for results:

```bash
curl http://localhost:8000/api/v1/scans/1
```

List recent scans:

```bash
curl http://localhost:8000/api/v1/scans/
```


### Request body (`POST /api/v1/scans/`)

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `target_url` | string | Yes | Base URL of the API under test |
| `spec_url` | string | No | URL serving the OpenAPI/Swagger spec |
| `spec` | string | No | Raw spec content (JSON or YAML) — use instead of `spec_url` |
| `auth_headers` | object | No | Extra headers sent with every request (user A) |
| `second_auth_headers` | object | No | Credentials of a second user, used for IDOR checks |
| `allow_writes` | boolean | No | When false, non-GET endpoints are not attacked directly |

Send either `spec_url` or `spec`, not both. If neither is given, the scanner tries common discovery paths (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, …) on the target.

### Responses

- `GET /` — health check
- `POST /api/v1/scans/` — create and queue a scan (202)
- `GET /api/v1/scans/` — last 50 scans
- `GET /api/v1/scans/{scan_id}` — a single scan with its vulnerabilities

## Safety rules (read before scanning)

The scanner is designed for **your own APIs or APIs you have explicit written permission to test**:

- **Allowlist:** only hosts in `SCAN_ALLOWED_HOSTS` can be scanned (default: `localhost:3000`, `127.0.0.1:3000`, `localhost:5173`). Add targets you own to this list in `.env`.
- **SSRF protection:** link-local and cloud-metadata addresses are blocked; remote `$ref` URLs in specs are ignored.
- **Rate limiting:** `SCAN_RPS` requests per second, `SCAN_TIMEOUT` per request, `SCAN_MAX_REQUESTS` hard cap per scan.
- **Destructive checks:** non-GET checks (mass assignment) only run when `allow_writes: true` is sent.

## Project layout

```
app/
  main.py              # FastAPI app, CORS, routers, startup table creation
  core/
    config.py          # pydantic-settings (.env) configuration
    database.py        # async engine, session factory, get_db dependency
  models/
    scan.py            # Scan, Vulnerability SQLAlchemy models + Severity enum
  schemas/
    scan.py            # Pydantic request/response schemas
  routers/
    scans.py           # POST / GET /api/v1/scans/ endpoints
  scanner/
    engine.py          # background scan job: parse spec -> run checks -> store findings
    http.py            # check_target allowlist + SafeClient
    spec.py            # OpenAPI loading, $ref resolution, endpoint extraction
  (scanner checks: missing auth, mass assignment, IDOR, SQL injection — see AGENTS.md Phase 1)
tests/                 # test suite (run with pytest)
```

## Running tests

```bash
pytest
```

## Roadmap

The full 4-phase plan:

1. **Core scanner** (current): FastAPI endpoint, OpenAPI parser, 4 vulnerability checks, PostgreSQL storage, JSON report
2. **CI/CD integrations:** GitHub Action / GitLab CI templates, Slack/Discord webhooks, API key auth, fail-build-on-critical
3. **Monetization:** user accounts, Stripe subscriptions, usage quotas, dashboard
4. **Advanced features:** custom rules, PDF compliance reports, scheduled scans, Celery + Redis workers, caching

## License

This project is under development; no license has been chosen yet.