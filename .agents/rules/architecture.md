---
description: Architectural boundaries, separation of responsibilities, and API/pipeline conventions for SafeScope.
---

# SafeScope Architecture Rules

## Separation of Responsibilities

Maintain strict boundaries across these 10 responsibilities:

1. **Frontend presentation** (`frontend/src/`) — UI, routing, charts, client-side state only.
2. **Backend API & business logic** (`backend/app/api/v1/`, `backend/app/core/`) — validation, auth/config, orchestration contracts.
3. **URL intelligence** (`backend/app/services/url_intelligence/`) — static URL parsing, normalization, IP-URL checks, DNS & TLS inspection.
4. **Browser sandbox orchestration** (`backend/app/services/sandbox_orchestrator/`) — dispatching and supervising ephemeral sandbox jobs.
5. **Browser behaviour monitoring** (`sandbox/runner/`) — Playwright telemetry, redirect chains, downloads, JS errors, screenshots.
6. **Threat & phishing detection** (`backend/app/services/phishing/`, `backend/app/services/threat_intel/`) — content/form/brand analysis and external reputation correlation.
7. **Risk assessment** (`backend/app/services/risk_engine/`) — explainable evidence-based scoring with provenance and coverage tracking.
8. **Database & persistence** (`backend/app/models/`, `backend/alembic/`) — PostgreSQL ORM models and migrations.
9. **Background processing** (`backend/app/workers/`) — Celery + Redis async scan pipeline.
10. **Reporting & forensics** (`backend/app/services/reporting/`) — structured report assembly and safe PDF export.

## Mandatory Constraints

- **Sandbox independence:** The browser sandbox runs in isolated containers (`sandbox/`). Never import Playwright or run untrusted web content inside the main FastAPI backend or Celery worker process.
- **Versioned REST API:** Expose backend endpoints under `/api/v1` with structured Pydantic v2 request/response schemas and matching TypeScript interfaces.
- **Asynchronous scans:** Execute long-running scans via Celery + Redis; never block HTTP request handlers waiting for browser sessions.
- **Evidence provenance:** Every indicator and external lookup must record source, timestamp, and collection status (`collected`, `unavailable`, `failed`, or `blocked`). Missing evidence must never be silently treated as safe.
- **Minimalism:** Do not create duplicate services, redundant abstractions, or unnecessary dependencies. Do not rewrite working modules without a documented reason.
