# SafeScope Architecture

**Status:** Implemented (Stages 0–7) — Core backend, isolated Docker/Playwright sandbox, egress proxy, URL intelligence, phishing analyzer, explainable risk engine, React dashboard, and production Compose configuration implemented. PDF export (`reporting/`) remains deferred.

---

## 1. Architectural Principles

1. **Strict isolation of untrusted content:** Neither the FastAPI server nor Celery workers may ever render URLs, execute JavaScript, or open downloaded files from submitted links.
2. **Modular separation of concerns:** Each core responsibility maps to a single well-defined directory with explicit input/output schemas.
3. **Versioned API contract:** Frontend and backend communicate exclusively through versioned REST endpoints (`/api/v1`) backed by Pydantic v2 schemas and matching TypeScript interfaces.
4. **Asynchronous scan execution:** Submitting a URL enqueues a background job and returns immediately; long-running browser analysis never blocks API workers.
5. **Evidence provenance & epistemic honesty:** Every collected signal records its source, timestamp, and collection status. Missing or blocked evidence is explicitly distinguished from evidence of safety.
6. **Defense in depth:** Browser-level checks (Playwright) are paired with container hardening and network-layer egress filtering.

---

## 2. Separation of Responsibilities

| # | Responsibility | Directory | Key Boundary |
| --- | --- | --- | --- |
| 1 | Frontend presentation | `frontend/src/` | UI components, routing, charts; consumes `/api/v1` via typed Axios client |
| 2 | Backend API & business logic | `backend/app/api/v1/`, `backend/app/core/` | Input validation, config, DI, thin routers |
| 3 | URL intelligence | `backend/app/services/url_intelligence/` | Static validation, normalization, IP-URL checks, DNS & TLS inspection |
| 4 | Browser sandbox orchestration | `backend/app/services/sandbox_orchestrator/` | Ephemeral container dispatch, timeouts, telemetry ingestion |
| 5 | Browser behaviour monitoring | `sandbox/runner/`, `sandbox/network/` | Playwright event capture, egress proxy, download quarantine, screenshots |
| 6 | Threat & phishing detection | `backend/app/services/phishing/`, `backend/app/services/threat_intel/` | Brand/form/content heuristics and external reputation adapters |
| 7 | Risk assessment | `backend/app/services/risk_engine/` | Explainable scoring, indicator weighting, coverage/confidence tracking |
| 8 | Database & persistence | `backend/app/models/`, `backend/alembic/` | SQLAlchemy ORM, PostgreSQL schema, Alembic migrations |
| 9 | Background processing | `backend/app/workers/` | Celery tasks over Redis broker/backend |
| 10 | Reporting & forensics | `backend/app/services/reporting/` | *Deferred optional module (PDF export not implemented yet)* |

---

## 3. System Component Architecture

```mermaid
flowchart TD
    subgraph Client["Analyst Environment"]
        FE["React + TypeScript Dashboard\n(frontend/)"]
    end

    subgraph ControlPlane["Trusted Backend Control Plane (backend/)"]
        API["FastAPI Server (/api/v1)"]
        DB[(PostgreSQL\nScans, Evidence, Reports)]
        REDIS[(Redis\nBroker & Result Backend)]
        WORKER["Celery Scan Worker"]
        URLSVC["URL Intelligence Service"]
        TISVC["Threat Intel Adapters"]
        ORCH["Sandbox Orchestrator"]
        PHISH["Phishing Detection Service"]
        RISK["Risk Assessment Engine"]
        REPORT["Forensic Reporting & PDF"]
    end

    subgraph UntrustedZone["Isolated Sandbox Zone (sandbox/)"]
        RUNNER["Ephemeral Sandbox Container\n(Non-root Docker + Playwright/Chromium)"]
        QUAR["Noexec Download Quarantine\n(Bounded tmpfs, SHA-256 only)"]
        PROXY["Hardened Egress Proxy\n(DNS Pinning + SSRF/Metadata Block)"]
    end

    EXT_TI["External Threat Intel APIs"]
    INTERNET((Public Internet))

    FE -->|HTTPS / REST /api/v1| API
    API --> DB
    API -->|Enqueue Job| REDIS
    API --> REPORT
    REPORT --> DB
    REDIS --> WORKER

    WORKER --> URLSVC
    WORKER --> TISVC
    WORKER --> ORCH
    WORKER --> PHISH
    WORKER --> RISK
    WORKER --> DB

    TISVC -->|Outbound API Queries| EXT_TI
    ORCH -->|Spawn & Supervise| RUNNER
    RUNNER --> QUAR
    RUNNER -->|Only Allowed Network Path| PROXY
    PROXY -->|Validated Public IPs Only| INTERNET
    RUNNER -.->|Structured Telemetry + Screenshot| ORCH
```

---

## 4. End-to-End Asynchronous Scan Lifecycle

```mermaid
sequenceDiagram
    actor Analyst
    participant FE as Frontend
    participant API as FastAPI (/api/v1)
    participant DB as PostgreSQL
    participant Q as Redis / Celery
    participant UI as URL Intelligence
    participant SB as Isolated Sandbox
    participant TI as Threat Intel
    participant RE as Risk Engine

    Analyst->>FE: Submit URL
    FE->>API: POST /api/v1/scans
    API->>API: Strict URL syntax & scheme validation
    API->>DB: Persist Scan (status: queued)
    API->>Q: Enqueue scan task
    API-->>FE: 202 Accepted (scan_id, status: queued)

    Q->>UI: Validate, normalize, inspect DNS & TLS
    UI-->>DB: Store static evidence (with status/timestamps)

    Q->>TI: Query configured reputation providers
    TI-->>DB: Store TI evidence (collected / unavailable / failed)

    Q->>SB: Dispatch ephemeral sandbox job
    Note over SB: Non-root container + egress proxy<br/>DNS pinning + redirect re-validation
    SB-->>Q: Telemetry, redirect chain, JS errors,<br/>forms, download hashes, screenshot
    Q-->>DB: Store behavioural evidence & metadata

    Q->>RE: Correlate phishing, URL, TI & sandbox evidence
    RE-->>DB: Store risk score, classification,<br/>explanations & evidence coverage

    loop Polling until terminal state
        FE->>API: GET /api/v1/scans/{scan_id}
        API-->>FE: Current status / completed report summary
    end
```

### Scan State Machine

Planned canonical scan states (locked in `DATABASE_DESIGN.md` during Stage 1):

- `queued` → `validating` → `analyzing_static` → `sandboxing` → `correlating` → `completed`
- Terminal error/rejection states: `blocked` (e.g., private/metadata target rejected pre-flight), `failed` (unrecoverable internal error), `timed_out` (sandbox execution exceeded time limit).
- Partial completions (e.g., external threat intel API unreachable) still transition to `completed` with explicit `evidence_status = unavailable` recorded on the missing signal(s) and surfaced in the risk report.

---

## 5. API Design Conventions

- Base path: `/api/v1` (configurable via `API_V1_PREFIX`).
- Every endpoint uses explicit Pydantic v2 request/response models.
- Long-running scans return `202 Accepted` with a scan identifier and polling URL rather than blocking.
- Status endpoints are idempotent and safe to poll at `VITE_POLL_INTERVAL_MS`.
- Standard error envelope (to be finalized in `API_DOCUMENTATION.md` during Stage 1): `code`, `message`, `details`, `request_id`, `timestamp`.
- No raw stack traces, internal filesystem paths, or secrets are ever returned in API responses.

---

## 6. Evidence & Provenance Model

Every signal produced by SafeScope carries structured provenance metadata:

| Field | Purpose |
| --- | --- |
| `evidence_id` | Unique immutable identifier |
| `scan_id` | Parent scan reference |
| `source_module` | e.g., `url_intelligence`, `sandbox_runner`, `phishing`, `threat_intel:<provider>` |
| `collected_at` | UTC timestamp (ISO-8601) |
| `collection_status` | One of: `collected`, `unavailable`, `failed`, `blocked`, `not_applicable` |
| `payload` | Structured, schema-validated signal data (untrusted strings marked for UI escaping) |
| `error_reason` | Safe summary if `unavailable`, `failed`, or `blocked` |

### Missing-Evidence-vs-Safety Invariant

> **Absence of evidence is never evidence of safety.**

For example:
- If VirusTotal API is unconfigured or times out (`collection_status = unavailable`), its contribution is **excluded from safety credit** and flagged as a coverage gap — it is **not** recorded as "0 malicious engines / clean".
- If a sandbox session crashes or times out before page load completes, the risk engine lowers **evidence confidence/coverage** and clearly discloses incomplete behavioural observation.

---

## 7. Explainable Risk Assessment Engine Design

The Risk Engine (Stage 5) will evaluate normalized evidence records across four categories:

1. **URL & Infrastructure Indicators** (Module 1): IP-based URLs, suspicious lexicals/TLDs, homographs, TLS anomalies, suspicious DNS records.
2. **Behavioural & Network Indicators** (Module 3): multi-hop or cross-domain redirects, suspicious external domains, JS runtime anomalies, download attempts (especially executables/archives), login forms posting cross-origin.
3. **Phishing & Impersonation Indicators** (Module 4): credential collection forms, brand similarity mismatch, deceptive UI/content cues.
4. **External Threat Intelligence** (Module 5): reputation verdicts correlated with timestamps and provider provenance.

- `0–19`: `low` **only when** `evidence_coverage >= 0.5`; otherwise classified as `inconclusive`
- `20–39`: `moderate`
- `40–69`: `high`
- `70–100`: `critical`

Every final assessment persists structured `findings` rows and outputs:
- Numeric risk score (`0–100`) and classification (`low`, `moderate`, `high`, `critical`, or `inconclusive`).
- Evidence coverage ratio (fraction of expected checks successfully `collected`).
- Human-readable list of contributing **findings** (severity, confidence, score impact, explanation, supporting evidence, recommended action), summary string, and **missing/unavailable checks**.

---

## 8. Initial Architecture Decision Records (ADRs)

### ADR-001: Separate Sandbox Execution Boundary from Backend
- **Decision:** Run Playwright/Chromium exclusively in ephemeral Docker containers under `sandbox/`, completely isolated from the FastAPI server and Celery worker process.
- **Rationale:** Untrusted web pages exploit browser engines; co-locating Chromium inside the backend process would expose PostgreSQL credentials, Redis, API keys, and host resources.

### ADR-002: Network-Layer Egress Proxy with DNS Pinning
- **Decision:** Route all sandbox egress through a dedicated hardened egress proxy (`sandbox/network/`) that validates resolved IPs and pins connections to them, re-validating every redirect hop.
- **Rationale:** Playwright route interception alone cannot protect against low-level Chromium network paths, WebRTC leaks, or DNS rebinding TOCTOU races.

### ADR-003: Asynchronous Celery + Redis Pipeline with PostgreSQL
- **Decision:** Use PostgreSQL for durable scan/evidence persistence and Celery + Redis for async scan orchestration.
- **Rationale:** Browser scans take seconds to tens of seconds and require retry, timeout, concurrency caps, and clean horizontal scaling.

### ADR-004: Explicit Evidence Provenance & Missing-Evidence Invariant
- **Decision:** Persist explicit `collection_status` (`collected`, `unavailable`, `failed`, `blocked`) on every evidence record and compute an evidence coverage score alongside the risk score.
- **Rationale:** Prevents silent false-negative "safe" verdicts caused by missing API keys, DNS errors, timeouts, or network blocks.

### ADR-005: Stage-Gated Creation of `DATABASE_DESIGN.md` and `API_DOCUMENTATION.md`
- **Decision:** Defer `DATABASE_DESIGN.md` until Stage 1 (alongside SQLAlchemy/Alembic schema design) and `API_DOCUMENTATION.md` until Stage 1–2 (alongside real FastAPI OpenAPI specs).
- **Rationale:** Avoids speculative schema documentation that immediately drifts from implemented models and endpoints. *(Both documents are now created and synchronized with the implemented models and routes.)*

### ADR-006: Narrow Policy-Enforcing Docker API Gateway (`sandbox/docker_gateway/`)
- **Decision:** Replace broad third-party socket proxies (`tecnativa/docker-socket-proxy:0.3`) with a zero-dependency Python stdlib Docker API gateway (`safescope-docker-gateway:latest`) on `docker_control` (`internal: true`), and use an attach-free `SandboxManager` lifecycle (`create` → `start` → `wait` → `logs` → `kill`/`rm -f`).
- **Rationale:** `tecnativa/docker-socket-proxy:0.3` allowed `POST /containers/*/exec` whenever `CONTAINERS=1` and `POST=1`. The narrow gateway enforces exact method/path allow-lists, container name/ID scoping, and hardened container-create payload invariants while denying `exec`, `attach`, `archive`, privileged mode, bind mounts, and non-scan containers with HTTP `403`.
