# SafeScope Backend

Core API foundation, configuration, structured logging, centralized error handling, and health verification for **SafeScope**.

> **Current Stage:** **Stages 1A–6 Implemented & Verified (Uncommitted from Stage 1B onward)**
> The backend now includes database models (`scans`, `findings`, `evidence_records`, `redirect_hops`, `network_requests`, `download_artifacts`), Alembic migrations (`0002_findings_risk_categories`), Redis/Celery async scanning, URL intelligence (DNS/TLS/SSRF), hardened Docker/Playwright sandbox orchestration, phishing analysis, optional threat-intel blocklist lookup, explainable risk scoring, scan/dashboard REST APIs, and `Dockerfile`. PDF export (`app/services/reporting/`) is deferred.

---

## Technology Stack (Stage 1A–1B)

- **Python:** `3.12.10` (project root virtual environment: `D:\Hackathon\.venv`)
- **Framework:** FastAPI (`0.168.4`)
- **Validation & Settings:** Pydantic (`2.14.4`), pydantic-settings (`2.16.4`)
- **ASGI Server:** Uvicorn (`0.58.0`)
- **Database & Migrations:** SQLAlchemy (`2.1.10`), `psycopg[binary]` (`3.3.10`), Alembic (`1.20.1`), PostgreSQL 16 (`postgres:16-alpine`)
- **Queue & Broker:** Redis 7 (`redis:7-alpine`), `redis-py` (`7.4.1`), Celery (`5.7.0`)
- **Logging:** Python standard library (`json` and `text` structured formatters with redaction)
- **Testing:** Pytest (`8.4.2`), HTTPX (`0.29.0`)

---

## Directory Structure

| Path | Responsibility | Status |
| --- | --- | --- |
| `app/main.py` | FastAPI app factory (`create_app`), lazy PEP 562 `app`, lifespan logging, router & handler registration | Stage 1A |
| `app/core/config.py` | Centralized Pydantic Settings v2 configuration and cached `get_settings()` | Stage 1A |
| `app/core/logging.py` | Standard-library JSON/text structured logging with hardened secret/URI/cookie/JSON redaction | Stage 1A |
| `app/core/exceptions.py` | `AppException` and centralized HTTP/validation/unhandled handlers (preserves `HTTPException` headers) | Stage 1A |
| `app/schemas/health.py` | `HealthResponse` Pydantic schema | Stage 1A |
| `app/schemas/error.py` | `ErrorResponse`, `ErrorPayload`, `ErrorDetail` Pydantic schemas | Stage 1A |
| `app/api/v1/router.py` | Central versioned `/api/v1` router | Stage 1A |
| `app/api/v1/endpoints/health.py` | `GET /api/v1/health` operational health check | Stage 1A |
| `tests/` | Automated Pytest/HTTPX tests (`test_config.py`, `test_logging.py`, `test_error_handling.py`, `test_health.py`) | Stage 1A |
| `app/models/`, `alembic/` | SQLAlchemy 2.x ORM models (`scans`, `findings`, `evidence_records`, `redirect_hops`, `network_requests`, `download_artifacts`), session helper, and Alembic migrations (`0001`–`0002`) | Stage 1B / 4 |
| `app/workers/` | Redis client check, Celery app (`json`-only), `ping_worker`, and `run_url_scan` task | Stage 1B / 6 |
| `app/services/url_intelligence/` | SSRF network policy, URL validator/normalizer/lexical analyzer, `dnspython` A/AAAA/CNAME & IP-pinned TLS inspection | Stage 2 / 3 |
| `app/services/sandbox_orchestrator/` | Ephemeral hardened Docker `SandboxManager` with `docker rm -f` cleanup | Stage 2 |
| `app/services/phishing/` | Brand lookalikes, title mismatch, cross-origin/HTTP credential forms, urgency phrases, risky downloads | Stage 4 |
| `app/services/threat_intel/` | Optional local blocklist provider (`unavailable` when unconfigured) | Stage 4 |
| `app/services/risk_engine/` | Deterministic `0–100` scoring (`low`/`moderate`/`high`/`critical`/`inconclusive`) & findings | Stage 4 |
| `app/services/scan_service.py` | End-to-end `execute_scan_pipeline` orchestration | Stage 6 |
| `app/api/v1/endpoints/scans.py`, `dashboard.py` | `POST /api/v1/scans`, `GET /api/v1/scans`, `/{id}`, `/{id}/status`, `/{id}/evidence`, `GET /api/v1/dashboard/stats` | Stage 6 |
| `app/services/reporting/` | *Deferred optional PDF export (not implemented)* | Deferred |

---

## Requirements & Setup

All commands run from the repository root (`D:\Hackathon`) using the **single root Python 3.12 virtual environment** (`D:\Hackathon\.venv`). Do **not** create a second virtual environment inside `backend/`.

### 1. Activate the Root Virtual Environment (PowerShell)

```powershell
.\.venv\Scripts\Activate.ps1
python --version   # Expected: Python 3.12.10
```

### 2. Install Backend Dependencies (Editable + Dev)

```powershell
python -m pip install -e "backend[dev]"
```

Dependencies are declared in [pyproject.toml](pyproject.toml).

### 3. Environment Configuration

Copy the template if you need local overrides (never commit `.env`):

```powershell
Copy-Item backend\.env.example backend\.env
```

Stage 1A settings loaded by `app/core/config.py`:

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_NAME` | `SafeScope` | Non-empty string |
| `APP_VERSION` | `1.0.0` | Non-empty string |
| `APP_ENV` | `development` | `development`, `testing`, or `production` |
| `API_V1_PREFIX` | `/api/v1` | Must start with `/`, no trailing `/` or whitespace |
| `DEBUG` | `false` | Rejected when `APP_ENV=production` |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` |
| `LOG_FORMAT` | `json` | `json` or `text` |

---

## Running the Development Server

From `D:\Hackathon` (with `.venv` activated):

```powershell
python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
```

## Local Infrastructure, Migrations & Celery Worker (Stage 1B)

From `D:\Hackathon`:

```powershell
# 1. Start PostgreSQL 16 and Redis 7 (bound to 127.0.0.1 only)
docker compose up -d
docker compose ps

# 2. Apply Alembic migrations
python -m alembic -c backend/alembic.ini upgrade head

# 3. Start Celery worker (Windows solo pool)
$env:PYTHONPATH = "D:\Hackathon\backend"
python -m celery -A app.workers.celery_app:celery_app worker --pool=solo --loglevel=info
```

Endpoints available:

- **Liveness Check:** `GET /api/v1/health` (API process only; always 200 without external deps)
- **Readiness Check:** `GET /api/v1/health/ready` (`200` when Postgres + Redis reachable; `503` otherwise)
- **Submit Scan:** `POST /api/v1/scans` (`202 Accepted`)
- **List Scans:** `GET /api/v1/scans` (paginated, search, status & risk filters)
- **Scan Detail / Status / Evidence:** `GET /api/v1/scans/{id}`, `/{id}/status`, `/{id}/evidence`
- **Dashboard Stats:** `GET /api/v1/dashboard/stats`
- **Swagger UI / ReDoc / OpenAPI:** `/docs`, `/redoc`, `/api/v1/openapi.json`

### Health Check Response (`GET /api/v1/health`)

```json
{
  "status": "healthy",
  "application": "SafeScope",
  "version": "1.0.0",
  "environment": "development"
}
```

Reports operational status of the **FastAPI process only**. It intentionally does **not** fabricate status checks for PostgreSQL, Redis, Celery, or the browser sandbox.

---

## Running Automated Tests

From `D:\Hackathon` (with `.venv` activated):

```powershell
python -m pytest backend/tests -v
```

Tests run with isolated in-memory settings (`_env_file=None`) and require no external services.

---

## Security & Scope Boundaries

- **No untrusted execution:** Untrusted URLs, JavaScript, and downloaded files must never execute inside the backend or Celery worker process.
- **Safe logging:** `SensitiveDataFilter` redacts Bearer/Basic tokens (including punctuation), general URI credentials (`http(s)`, `postgresql(+asyncpg)`, `redis(s)`, including passwords with `@`), sensitive query/fragment parameters, quoted/JSON secret key-value pairs (preserving valid JSON), full `Cookie:`/`Set-Cookie:` header values, and nested/set/tuple/exception context objects. Request bodies and headers are never logged.
- **Safe errors:** All exceptions normalize to `{ "success": false, "error": { "code", "message", "details" } }` while preserving legitimate HTTP response headers (`Allow`, `WWW-Authenticate`, etc.). Stack traces, filesystem paths, raw validation input values, and 5xx internal exception details are never returned to clients.
- **CORS:** Configured via `CORS_ALLOWED_ORIGINS` (`CORSMiddleware`, no credentials; wildcard `*` rejected when `APP_ENV=production`).
- **No `.env` or `.venv/`** files are tracked in Git.
