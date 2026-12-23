# SafeScope Backend

Core API foundation, configuration, structured logging, centralized error handling, and health verification for **SafeScope**.

> **Current Stage:** **Stage 1A — Backend Foundation (Complete)**
> The backend currently runs independently with no external service dependencies. PostgreSQL, SQLAlchemy, Alembic, Redis, Celery, Playwright, Docker sandbox, URL intelligence, phishing detection, threat intelligence, risk scoring, and reporting are **not** implemented yet.

---

## Technology Stack (Stage 1A)

- **Python:** `3.12.10` (project root virtual environment: `D:\Hackathon\.venv`)
- **Framework:** FastAPI (`0.168.4`)
- **Validation & Settings:** Pydantic (`2.14.4`), pydantic-settings (`2.16.4`)
- **ASGI Server:** Uvicorn (`0.58.0`)
- **Logging:** Python standard library (`json` and `text` structured formatters with redaction)
- **Testing:** Pytest (`8.4.2`), HTTPX (`0.29.0`)

Future planned additions (not installed in Stage 1A): SQLAlchemy, Alembic, PostgreSQL driver, Redis, Celery.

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
| `app/models/`, `alembic/` | SQLAlchemy ORM models and migrations | Planned (Stage 1B) |
| `app/workers/` | Redis + Celery async scan pipeline | Planned (Stage 1C) |
| `app/services/*/` | URL intelligence, sandbox orchestration, phishing, threat intel, risk engine, reporting | Planned (Stages 2–5, 7) |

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

Endpoints available in Stage 1A:

- **Health Check:** `http://127.0.0.1:8000/api/v1/health`
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`
- **OpenAPI JSON:** `http://127.0.0.1:8000/api/v1/openapi.json`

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
- **No permissive CORS** is enabled in Stage 1A.
- **No `.env` or `.venv/`** files are tracked in Git.
