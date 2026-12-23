# SafeScope Official Development & Delivery Roadmap

SafeScope is being delivered for a hackathon on an approved, stage-wise schedule. Practical reliability, demonstrable end-to-end functionality, essential sandbox isolation/SSRF defense, and public HTTPS deployment are the highest priorities.

Each stage follows the agreed execution cycle (inspect → plan → implement → test → run/verify → security review → update docs → Git diff review → **wait for developer approval**).

---

## Stage Dependency Overview

```mermaid
flowchart LR
    S0["Stage 0\nFoundation"] --> S1A["Stage 1A\nFastAPI Base"]
    S1A --> S1B["Stage 1B\nPostgres, Alembic,\nRedis & Celery"]
    S1B --> S2["Stage 2\nIsolated Browser\nSandbox"]
    S2 --> S3["Stage 3\nURL Intel &\nWebsite Inspection"]
    S3 --> S4["Stage 4\nThreat Detection &\nRisk Scoring"]
    S1B --> S5["Stage 5\nReact Frontend"]
    S4 --> S5
    S5 --> S6["Stage 6\nE2E Integration &\nSecurity Verification"]
    S6 --> S7["Stage 7\nProduction Deploy\n& Public HTTPS"]
    S7 --> S8["Stage 8\nFinal Demo &\nPresentation"]
```

---

## Official Stages

### Stage 0 — Engineering Foundation *(Completed)*
- **Commits:** `3b2f641`, `41fdf6f` on `origin/main`
- **Deliverables:** Repository structure, `.gitignore`, safe `.env.example` templates, persistent workspace rules (`AGENTS.md`, `.agents/rules/`), core design docs (`README.md`, `ARCHITECTURE.md`, `SECURITY_DESIGN.md`, `PROJECT_STATUS.md`, `IMPLEMENTATION_LOG.md`, `docs/FOUNDATION_CHECKLIST.md`).

### Stage 1A — FastAPI Foundation & Security Hardening *(Completed & Pushed)*
- **Commit:** `f3898f2` on `origin/main`
- **Verification:** `47/47` Pytest tests passed (`1` upstream Starlette/`httpx` deprecation warning), `27/27` adversarial redaction probes passed, `pip check` clean, live Uvicorn smoke check verified.
- **Deliverables:** FastAPI app factory with lazy PEP 562 `app`, Pydantic Settings v2, hardened standard-library JSON/text logging with redaction, centralized error handling preserving HTTP headers, `GET /api/v1/health`, and `backend/pyproject.toml`.

### Stage 1B — PostgreSQL, SQLAlchemy, Migrations, Redis & Celery *(Completed — Uncommitted)*
- **Dependencies:** Stage 1A committed (`f3898f2`).
- **Status:** Implemented & verified against live PostgreSQL 16 (`postgres:16-alpine`), Redis 7 (`redis:7-alpine`), Alembic roundtrip (`0001` ↔ `0002`), Celery `ping_worker`, and `GET /api/v1/health/ready`.

### Stage 2 — Isolated Browser Sandbox (Docker, Chromium & Playwright) *(Completed — Uncommitted)*
- **Status:** `safescope-sandbox:latest` (`UID 10001`, Playwright `1.52.0`) and `safescope-egress-proxy:latest` (`UID 10002`, async HTTP/CONNECT proxy with DNS pinning) built and verified live with hardening, direct-bypass, and 8/8 SSRF `403` probes.

### Stage 3 — URL Intelligence & Website Inspection *(Completed — Uncommitted)*
- **Status:** URL validator/normalizer/lexical analyzer, `dnspython` A/AAAA/CNAME, IP-pinned TLS inspection, and Playwright DOM/form/redirect/network/download telemetry implemented and verified.

### Stage 4 — Threat Detection, Phishing Indicators & Explainable Risk Scoring *(Completed — Uncommitted)*
- **Status:** Brand lookalike/title mismatch, cross-origin & HTTP credential forms, urgency phrases, optional local blocklist (`unavailable` when unconfigured), deterministic `0–100` scoring (`low`/`moderate`/`high`/`critical`/`inconclusive`) with missing-evidence disclosure implemented and verified.

### Stage 5 — React Frontend, Scan Interface, Results, History & Dashboard *(Completed — Uncommitted)*
- **Status:** Full React + TypeScript + Vite + Tailwind + Recharts app under `frontend/` (`Dashboard`, `Scanner`, `Results`, `History`, `Evidence`, `About`), typed Axios client, `8/8` Vitest tests passed, `tsc -b && vite build` clean.

### Stage 6 — Full Application Integration, E2E Testing & Security Verification *(Completed — Uncommitted)*
- **Status:** `105/105` Pytest tests passed (`0` skipped), live 2-scan Playwright Chromium E2E pipeline verified (phishing `CRITICAL 100/100` + metadata redirect `BLOCKED 403`), live API probe verified against PostgreSQL 16, zero leftover scan containers.

### Stage 7 — Production Deployment, HTTPS & Monitoring *(Prepared — Pending VPS & Domain)*
- **Status:** `backend/Dockerfile`, `frontend/Dockerfile`, `frontend/nginx.conf`, `deploy/Caddyfile`, `.env.production.example`, `docker-compose.prod.yml` (validated cleanly), and `docs/DEPLOYMENT.md` prepared. Live public HTTPS deployment awaits a Linux VPS, domain DNS, and explicit approval for hosting.

### Stage 8 — Final Hackathon Demonstration, Documentation & Presentation *(Ready for Rehearsal)*
- **Status:** Documentation synchronized with live verification outputs. Demo can run locally end-to-end immediately with zero fabricated results.

---

## Cross-Stage Deployment-First Invariants

Maintain these invariants in every stage from Stage 1B onward:

- **Environment-based config only:** No hardcoded URLs, secrets, or machine-specific paths (`D:\Hackathon\...`).
- **Secrets outside Git:** Use `.env.example` templates and deployment secret injection.
- **Container compatibility:** Every service ships with reproducible Docker configuration, health checks, and clean restart behavior.
- **Persistent storage:** PostgreSQL data stored on named/persistent volumes (and bounded artifact storage separated cleanly).
- **Distinct dev vs. prod configs:** Debug disabled in production, restrictive CORS/origins, proper TLS termination at reverse proxy.
- **Secure worker-to-sandbox boundary:** No Docker socket mounted in the FastAPI API process; controlled internal network and egress proxy for browser containers.

---

## Final Delivery Standard

SafeScope is complete only when all items below are empirically verified:

- [x] Core URL scanning works end-to-end (live Playwright Chromium E2E scans verified against PostgreSQL 16 + API)
- [x] Browser isolation & SSRF/DNS-rebinding defenses are demonstrated via tests (`29` policy tests + live hardening/bypass/8-probe SSRF + live 302 metadata redirect block)
- [x] Evidence collection and provenance/failure states work accurately (`collected`/`unavailable`/`failed`/`blocked`/`not_applicable`)
- [x] Risk assessment is explainable and distinguishes missing evidence from safety (`low` gated on `>= 0.5` coverage; `inconclusive` otherwise)
- [x] Frontend and backend are fully integrated with scan history (`8/8` Vitest + clean `tsc -b && vite build`)
- [x] Automated unit, integration, security, and E2E tests pass (`105/105` Pytest, `8/8` Vitest, `0` skipped)
- [ ] Production deployment works with persistent storage, health checks, and HTTPS *(Compose, Dockerfiles, Caddyfile, and docs ready; awaiting Linux VPS & domain)*
- [ ] Public HTTPS URL is live and verified *(Blocked on VPS/domain/hosting approval)*
- [ ] Live hackathon demonstration runs without fabricated results *(Ready locally; final rehearsal pending)*
