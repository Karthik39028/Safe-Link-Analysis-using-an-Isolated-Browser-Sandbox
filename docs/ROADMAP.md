# SafeScope Implementation Roadmap

SafeScope is delivered strictly **stage by stage**. Each stage ends with automated verification, updated documentation, a commit summary, and an **explicit user approval gate** before the next stage begins.

---

## Stage Dependency Overview

```mermaid
flowchart LR
    S0["Stage 0\nFoundation"] --> S1["Stage 1\nBackend, DB & Queue"]
    S1 --> S2["Stage 2\nURL Intelligence (Mod 1)"]
    S2 --> S3["Stage 3\nIsolated Sandbox & Monitoring (Mods 2–3)"]
    S3 --> S4["Stage 4\nPhishing Detection (Mod 4)"]
    S4 --> S5["Stage 5\nThreat Intel & Risk Engine (Mods 5–6)"]
    S1 --> S6["Stage 6\nSecurity Dashboard (Mod 7)"]
    S5 --> S6
    S5 --> S7["Stage 7\nForensic Reporting & PDF (Mod 8)"]
    S6 --> S8["Stage 8\nE2E, Security Audit & Release"]
    S7 --> S8
```

---

## Stage 0 — Project Initialization & Engineering Foundation *(Current)*

- **Dependencies:** None
- **Deliverables:**
  - Directory skeleton (`frontend/`, `backend/`, `sandbox/`, `docs/`, `prompts/`, `tests/`, `.agents/rules/`).
  - `.gitignore` and safe `.env.example` templates.
  - Persistent workspace rules (`AGENTS.md` + modular `.agents/rules/*.md`).
  - Core docs: `README.md`, `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `SECURITY_DESIGN.md`, `IMPLEMENTATION_LOG.md`, `docs/ROADMAP.md`, `docs/FOUNDATION_CHECKLIST.md`.
- **Verification Gate:** All Stage 0 checklist items verified in [FOUNDATION_CHECKLIST.md](FOUNDATION_CHECKLIST.md).
- **Out of Scope:** Dependency installation, scanning logic, Docker execution, dashboard UI, fake results, auto Git commit/push.

---

## Stage 1 — Core Backend Scaffold, Database Design & Base API

- **Dependencies:** Stage 0 approved; Python 3.12 environment strategy confirmed (local or Docker).
- **Deliverables:**
  - FastAPI application skeleton (`/api/v1/health`, versioned router structure, Pydantic v2 settings/error envelope, structured secret-safe logging).
  - PostgreSQL + SQLAlchemy ORM models & initial Alembic migration (`scans`, `evidence_records`, `redirect_hops`, `network_requests`, `downloads`, `risk_assessments`, `reports`).
  - Redis + Celery worker scaffold & local `docker-compose.yml` for dev infrastructure (Postgres & Redis only — **no** unhardened sandbox yet).
  - Documentation created: `DATABASE_DESIGN.md` and initial `API_DOCUMENTATION.md`.
- **Verification Gate:** Pytest unit + DB migration + API health/validation integration tests pass.

---

## Stage 2 — Module 1: URL Intelligence Engine

- **Dependencies:** Stage 1 approved.
- **Deliverables:**
  - URL validation, canonical normalization, scheme enforcement (`http`/`https` only), IDN/punycode handling.
  - Domain/hostname extraction, IP-based URL detection (IPv4/IPv6/hex/obfuscated forms).
  - Suspicious URL pattern heuristics (length, encoding, misleading subdomains, `@` authority tricks, risky ports).
  - DNS record inspection & pre-flight private/metadata IP rejection.
  - HTTPS/TLS certificate inspection (issuer, validity, SAN mismatch, self-signed/expired checks) with explicit `collection_status`.
  - `/api/v1/scans` submission endpoint wired to async Celery URL intelligence stage.
- **Verification Gate:** Pytest unit/integration tests + SEC-01/SEC-02/SEC-03 static/pre-flight tests pass.

---

## Stage 3 — Modules 2 & 3: Isolated Browser Sandbox & Behaviour Monitoring

- **Dependencies:** Stage 2 approved; Docker daemon verified with Linux container support.
- **Deliverables:**
  - Hardened sandbox Docker image (non-root, `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, bounded `noexec,nosuid,nodev` `tmpfs`, seccomp profile, zero Docker socket).
  - Hardened egress proxy (`sandbox/network/`) enforcing DNS pinning, IPv4/IPv6/IPv4-mapped deny-lists, cloud metadata blocking, and per-redirect-hop re-validation.
  - Ephemeral Playwright/Chromium runner (`sandbox/runner/`) with restricted permissions, CPU/RAM/PID/time caps, download quarantine (SHA-256 only, no execution), and cleanup watchdog.
  - Behaviour monitoring telemetry: HTTP requests, redirect chains, external domains, JS console/page errors, login form detection, download attempts, bounded screenshot capture.
  - Backend `sandbox_orchestrator` service ingesting structured telemetry with provenance.
- **Verification Gate:** Security containment tests **SEC-01 through SEC-09** in `tests/security/` executed and passing against controlled local mock fixtures.

---

## Stage 4 — Module 4: Phishing & Brand Impersonation Detection

- **Dependencies:** Stage 3 approved.
- **Deliverables:**
  - Credential harvesting form analyzer (password fields, cross-origin form actions, hidden inputs, suspicious submit targets).
  - Domain similarity & lookalike detection (Levenshtein/edit distance, homoglyph/punycode checks, brand keyword abuse).
  - Fake login interface & content indicator analysis (urgent lures, brand title/logo domain mismatches).
  - Structured phishing indicators stored as provenance-tracked evidence records.
- **Verification Gate:** Pytest unit/integration tests against synthetic benign and phishing HTML fixtures (zero live malicious site dependencies).

---

## Stage 5 — Modules 5 & 6: Threat Intelligence & Explainable Risk Assessment Engine

- **Dependencies:** Stage 4 approved.
- **Deliverables:**
  - Modular threat intelligence adapter interface (`backend/app/services/threat_intel/`) supporting configured providers (e.g., VirusTotal, URLScan, Google Safe Browsing, AbuseIPDB) with timeouts, rate limits, caching, and graceful `unavailable`/`failed` states.
  - Evidence correlation layer combining URL, sandbox, phishing, and external TI records with timestamps and provenance.
  - Explainable Risk Assessment Engine (`backend/app/services/risk_engine/`): `0–100` score, risk classification (`safe`, `suspicious`, `malicious`, `inconclusive`), evidence coverage percentage, factor-by-factor explanations, and explicit missing-evidence disclosure.
- **Verification Gate:** Tests verifying scoring accuracy, explainability output, and the **missing-evidence-is-not-safety** invariant when providers are missing or fail.

---

## Stage 6 — Module 7: Security Dashboard Frontend

- **Dependencies:** Stage 1 API contract locked & Stage 5 complete (or mocked cleanly in tests only, never fake data in production app).
- **Deliverables:**
  - React + TypeScript + Vite + Tailwind CSS application under `frontend/`.
  - Typed Axios API client (`src/api/`) and interfaces (`src/types/`).
  - Dashboard KPIs (total scans, safe/suspicious/malicious/inconclusive counts), Recharts risk distribution & network activity visualizations.
  - Scan submission form with live polling status, scan history table with filters/pagination, and detailed investigation view (evidence provenance, screenshots, redirect chain, network table, risk breakdown).
  - Explicit loading, empty, and error states; strict XSS-safe rendering of untrusted scan fields.
- **Verification Gate:** Vitest component/unit tests, TypeScript strict check, build check, and SEC-10 XSS escaping verification pass.

---

## Stage 7 — Module 8: Forensic Reporting & Safe PDF Export

- **Dependencies:** Stage 5 approved.
- **Deliverables:**
  - Structured forensic report builder (`backend/app/services/reporting/`) consolidating metadata, URL intelligence, screenshots, redirect chain, network evidence, phishing indicators, threat intel, risk breakdown, and evidence gaps.
  - Safe PDF generation endpoint (`/api/v1/scans/{id}/report.pdf`) with HTML sanitization and disabled external network/local-file resource fetching.
  - Frontend download integration and report preview.
- **Verification Gate:** Integration tests verifying report completeness + SEC-11 PDF SSRF/LFI prevention test pass.

---

## Stage 8 — End-to-End Integration, Security Audit & Release Readiness

- **Dependencies:** Stages 0–7 approved.
- **Deliverables:**
  - Full Playwright E2E suite (`tests/e2e/`) exercising submission → async scan → live status → dashboard inspection → PDF report export against controlled local test fixtures.
  - Complete security test regression pass (`tests/security/`).
  - Deployment/operator documentation, backup/cleanup procedures, secret audit, and final `README.md` / `PROJECT_STATUS.md` / `IMPLEMENTATION_LOG.md` updates.
- **Verification Gate:** All test suites pass with zero critical unresolved security findings; final commit summary prepared.
