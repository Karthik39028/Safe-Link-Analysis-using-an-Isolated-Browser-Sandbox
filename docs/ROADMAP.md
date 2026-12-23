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

### Stage 1B — PostgreSQL, SQLAlchemy, Migrations, Redis & Celery *(Next Milestone)*
- **Dependencies:** Stage 1A committed (`f3898f2`) and explicit developer authorization.
- **Deliverables:**
  - Local dev `docker-compose.yml` for PostgreSQL and Redis (health checks, persistent DB volume, distinct dev/prod config).
  - SQLAlchemy 2.x ORM models & Alembic migrations (`DATABASE_DESIGN.md`).
  - Redis broker/result backend & Celery worker scaffold with a minimal verified background task.
  - Database & worker readiness checks integrated without fabricating unverified statuses.
- **Verification Gate:** Alembic upgrade/downgrade test, DB integration test, real Celery task execution through Redis, and FastAPI startup verification.

### Stage 2 — Isolated Browser Sandbox (Docker, Chromium & Playwright)
- **Dependencies:** Stage 1B approved; Docker Desktop Linux engine active.
- **Deliverables:**
  - Disposable, non-root sandbox container (`sandbox/docker/`) with `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, bounded `noexec,nosuid,nodev` `tmpfs`, CPU/RAM/PID/execution-time limits, zero Docker socket access, and no persistent cookies/credentials.
  - Hardened network-layer egress proxy (`sandbox/network/`) enforcing scheme allow-list (`http`/`https`), DNS resolution validation & IP pinning (SSRF & DNS rebinding defense), blocking loopback/private/link-local/CGNAT/ULA/cloud metadata IPs, and per-redirect-hop re-validation.
  - Safe download quarantine (size cap, non-executable, SHA-256 metadata only).
- **Verification Gate:** Automated sandbox isolation, SSRF, metadata, redirect-to-private-IP, DNS rebinding, and timeout/resource-limit tests in `tests/security/`.

### Stage 3 — URL Intelligence & Website Inspection
- **Dependencies:** Stage 2 approved.
- **Deliverables:**
  - URL validation, canonical normalization, IP-based URL detection, suspicious lexical heuristics.
  - DNS inspection & HTTPS/TLS certificate inspection.
  - Sandbox Playwright inspection collecting redirect chains, HTTP network requests, external domains, JS/console errors, DOM & login/credential form metadata, download attempts, and bounded screenshot capture.
  - Explicit provenance & collection status (`collected`, `unavailable`, `failed`, `blocked`) on all evidence records.
- **Verification Gate:** Unit, integration, and live sandbox fixture tests covering benign, redirecting, failing, and timed-out URLs.

### Stage 4 — Threat Detection, Phishing Indicators & Explainable Risk Scoring
- **Dependencies:** Stage 3 approved.
- **Deliverables:**
  - Phishing & impersonation indicators (credential forms, cross-origin form actions, domain similarity/lookalikes, brand/content mismatches).
  - Optional external threat-intelligence provider correlation (gracefully marking unconfigured/failing providers `unavailable` — never as clean).
  - Evidence-based risk assessment engine (`0–100` score, classification, evidence coverage ratio, human-readable explanations, explicit disclosure of missing evidence).
- **Verification Gate:** Synthetic benign/phishing fixture tests + explicit **missing-evidence-is-not-safety** test cases.

### Stage 5 — React Frontend, Scan Interface, Results, History & Dashboard
- **Dependencies:** Stage 1B API contract & Stage 4 scoring outputs.
- **Deliverables:**
  - React + TypeScript + Vite + Tailwind CSS app under `frontend/` with typed Axios client (`src/api/`).
  - URL submission form, live scan status polling, investigation detail view (evidence, redirects, network activity, risk explanations, screenshots), scan history table, and dashboard KPIs/charts.
  - Loading, empty, and error states on every view; strict XSS-safe rendering of untrusted scan fields.
- **Verification Gate:** Vitest component tests, strict TypeScript build, and XSS escaping checks.

### Stage 6 — Full Application Integration, E2E Testing & Security Verification
- **Dependencies:** Stage 5 approved.
- **Deliverables:**
  - End-to-end verification of the complete 9-step workflow (submit → validate → create job → worker processes → isolated browser inspects → evidence collected → risk assessment generated → results stored → frontend displays).
  - Error, timeout, and SSRF/containment regression suites (`tests/e2e/`, `tests/security/`).
  - Optional forensic PDF export if schedule permits after the core workflow is solid.
- **Verification Gate:** All automated test suites passing with zero critical unresolved security findings.

### Stage 7 — Production Deployment, HTTPS & Monitoring
- **Dependencies:** Stage 6 approved; hosting provider evaluated for container isolation and egress control feasibility.
- **Deliverables:**
  - Production Docker Compose deployment on a suitable cloud VPS (frontend, FastAPI backend, PostgreSQL with persistent volume, Redis, Celery worker, isolated browser execution service, reverse proxy with HTTPS).
  - Distinct production env config, secret management, health checks, restart policies, logs, and basic monitoring.
  - Verified public HTTPS URL accessible externally.
- **Verification Gate:** Live smoke & core-workflow verification over public HTTPS (no fabricated results).

### Stage 8 — Final Hackathon Demonstration, Documentation & Presentation
- **Dependencies:** Stage 7 verified.
- **Deliverables:**
  - Final documentation refresh (`README.md`, `PROJECT_STATUS.md`, `IMPLEMENTATION_LOG.md`, deployment/demo guide).
  - Rehearsed live demonstration workflow using real inspections (and clearly labeled test fixtures only where illustrating edge cases).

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

- [ ] Core URL scanning works end-to-end
- [ ] Browser isolation & SSRF/DNS-rebinding defenses are demonstrated via tests
- [ ] Evidence collection and provenance/failure states work accurately
- [ ] Risk assessment is explainable and distinguishes missing evidence from safety
- [ ] Frontend and backend are fully integrated with scan history
- [ ] Automated unit, integration, security, and E2E tests pass
- [ ] Production deployment works with persistent storage, health checks, and HTTPS
- [ ] Public HTTPS URL is live and verified
- [ ] Live hackathon demonstration runs without fabricated results
