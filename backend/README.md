# SafeScope Backend

Core API, orchestration, intelligence, risk assessment, and persistence layer for **SafeScope**.

## Planned Technology Stack

- Python 3.12 (target runtime)
- FastAPI
- Pydantic (v2)
- SQLAlchemy & Alembic
- PostgreSQL
- Redis & Celery (asynchronous scan execution)
- Pytest (unit, integration, and security testing)

## Directory Structure

| Path | Responsibility |
| --- | --- |
| `app/api/v1/` | Versioned REST API routers (`/api/v1`) and request handlers |
| `app/core/` | Configuration loading, structured logging, security helpers, dependencies |
| `app/models/` | SQLAlchemy ORM models and database session configuration |
| `app/schemas/` | Pydantic request/response and evidence provenance schemas |
| `app/services/url_intelligence/` | Module 1: URL normalization, validation, IP-URL checks, DNS & TLS inspection |
| `app/services/sandbox_orchestrator/` | Ephemeral sandbox session lifecycle dispatch & telemetry ingestion (never executes untrusted content in-process) |
| `app/services/phishing/` | Module 4: Brand impersonation, login form, domain similarity & content analysis |
| `app/services/threat_intel/` | Module 5: External reputation provider adapters & correlation |
| `app/services/risk_engine/` | Module 6: Explainable evidence-based scoring & missing-evidence tracking |
| `app/services/reporting/` | Module 8: Forensic report assembly & safe PDF generation |
| `app/workers/` | Celery tasks and async scan pipeline orchestration |
| `alembic/` | Database migration scripts |

## Hard Security Boundary

- **NEVER** execute untrusted URLs, JavaScript, or downloaded files inside the backend or Celery worker process.
- All active website rendering happens exclusively inside the isolated `sandbox/` container environment.
- Never log API keys, database credentials, cookies, or submitted website credentials.
- Distinguish missing evidence (`unavailable` / `failed`) from evidence of safety (`clean`).

## Current Status

**Stage 0 (Foundation):** Directory skeleton and `.env.example` created only. No dependencies installed and no endpoints implemented yet. Planned across **Stages 1–5 and 7**.
