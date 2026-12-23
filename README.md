# SafeScope

**Safe Link Analysis Using an Isolated Browser Sandbox**

SafeScope is a cybersecurity URL analysis platform designed to inspect suspicious websites inside a hardened, ephemeral browser sandbox without exposing the user's browser or host system. Instead of relying solely on static URL reputation databases, SafeScope combines static URL/DNS/TLS intelligence, real behavioural telemetry from an isolated Playwright/Chromium container, phishing heuristics, external threat intelligence, and explainable risk scoring to produce detailed forensic reports.

> **Current Development Stage:** **Stage 0 — Project Initialization & Engineering Foundation** (complete, pending approval before Stage 1). No scanning engine, Docker sandbox execution, database, or dashboard UI has been implemented yet.

---

## Core Modules

| Module | Name | Purpose | Planned Stage |
| --- | --- | --- | --- |
| 1 | **URL Intelligence Engine** | URL validation, normalization, hostname/IP detection, suspicious pattern checks, DNS records, HTTPS/TLS certificate inspection | Stage 2 |
| 2 | **Isolated Browser Sandbox** | Ephemeral Docker + Playwright/Chromium sessions with non-root execution, resource limits, network-layer SSRF/DNS-rebinding defenses, and download quarantine | Stage 3 |
| 3 | **Behaviour Monitoring** | HTTP request logging, redirect chain tracking, external domain detection, JS errors, login form & download detection, screenshot capture | Stage 3 |
| 4 | **Phishing Detection** | Fake login interfaces, brand impersonation, credential harvesting form analysis, domain similarity, content classification | Stage 4 |
| 5 | **Threat Intelligence** | External reputation provider integration, provenance tracking, timestamps, correlation with sandbox evidence | Stage 5 |
| 6 | **Risk Assessment Engine** | Explainable evidence-based scoring, risk classification, factor breakdown, explicit missing-evidence vs. safety distinction | Stage 5 |
| 7 | **Security Dashboard** | Scan metrics, classifications, risk distribution charts, scan history, live status, investigation details, network visualization | Stage 6 |
| 8 | **Reporting & Forensics** | Structured reports, screenshots, redirect chains, network evidence, risk explanations, sanitized PDF export | Stage 7 |

---

## High-Level Architecture

```mermaid
flowchart LR
    U[Analyst Browser] --> FE["Frontend (React + TS + Vite)"]
    FE -->|REST /api/v1| API["FastAPI Backend"]
    API --> DB[(PostgreSQL)]
    API --> Q[(Redis / Celery)]
    Q --> W["Async Scan Worker"]
    W --> URLI["URL Intelligence"]
    W --> TI["Threat Intelligence"]
    W --> ORCH["Sandbox Orchestrator"]
    ORCH --> SB["Isolated Browser Sandbox\n(Docker + Playwright/Chromium)"]
    SB -->|All Traffic Forced| EP["Hardened Egress Proxy\n(DNS Pinning + SSRF Block)"]
    EP --> NET((Public Internet))
    W --> PH["Phishing & Risk Engine"]
    PH --> DB
    API --> RPT["Forensic Reporting / PDF"]
```

For full trust boundaries, ADRs, evidence provenance, and lifecycle flows, see [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY_DESIGN.md](SECURITY_DESIGN.md).

---

## Technology Stack

| Layer | Planned Technologies |
| --- | --- |
| **Frontend** | React.js, TypeScript, Vite, Tailwind CSS, Axios, React Router, Recharts, Lucide React |
| **Backend** | Python 3.12, FastAPI, Pydantic (v2), SQLAlchemy, Alembic |
| **Browser Sandbox** | Docker, Playwright, Chromium, hardened egress proxy |
| **Data & Queue** | PostgreSQL, Redis, Celery |
| **Testing** | Pytest, Vitest, Playwright, API integration tests, security containment tests |
| **Version Control** | Git & GitHub (`SafeScope`) |

---

## Repository Structure

```text
SafeScope/
├── .agents/rules/                # Persistent workspace rules (architecture, coding, security, git)
├── backend/                      # FastAPI backend, services, workers, Alembic migrations
│   ├── alembic/
│   ├── app/
│   │   ├── api/v1/
│   │   ├── core/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   │   ├── phishing/
│   │   │   ├── reporting/
│   │   │   ├── risk_engine/
│   │   │   ├── sandbox_orchestrator/
│   │   │   ├── threat_intel/
│   │   │   └── url_intelligence/
│   │   └── workers/
│   ├── .env.example
│   └── README.md
├── docs/                         # Roadmap, foundation checklist, documentation index
│   ├── FOUNDATION_CHECKLIST.md
│   ├── README.md
│   └── ROADMAP.md
├── frontend/                     # React + TypeScript + Vite security dashboard
│   ├── src/
│   │   ├── api/
│   │   ├── components/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── types/
│   │   └── utils/
│   ├── .env.example
│   └── README.md
├── prompts/                      # Reusable stage prompts (no secrets or live scan data)
│   ├── README.md
│   └── stage-template.md
├── sandbox/                      # Isolated Docker + Playwright browser sandbox
│   ├── docker/
│   ├── network/
│   ├── runner/
│   ├── .env.example
│   └── README.md
├── tests/                        # Automated unit, integration, e2e, and security tests
│   ├── e2e/
│   ├── integration/
│   ├── security/
│   ├── unit/
│   └── README.md
├── .env.example                  # Root stack configuration template (no real secrets)
├── .gitignore                    # Blocks .env, secrets, certs, cookies, sandbox captures, reports
├── AGENTS.md                     # Top-level persistent project agent rules
├── ARCHITECTURE.md               # System design, data flows, evidence model & ADRs
├── IMPLEMENTATION_LOG.md         # Chronological record of verified milestones
├── PROJECT_STATUS.md             # Current stage, module progress, gaps, next milestone
├── README.md                     # Project overview (this file)
└── SECURITY_DESIGN.md            # Threat model, container hardening & SSRF/DNS-rebinding design
```

---

## Environment & Tooling Requirements

### Target Stack Versions

- **Python:** `3.12` (backend & sandbox container target)
- **Node.js / npm:** LTS Node.js with npm
- **Docker:** Docker Engine / Docker Desktop with Linux container support
- **PostgreSQL:** 15+ (via Docker Compose or local service)
- **Redis:** 7+ (via Docker Compose or local service)
- **Git:** 2.x

### Local Environment Status (Inspected 2026-12-23)

| Tool | Observed Locally | Status |
| --- | --- | --- |
| Python | `3.14.7` (`C:\Python314\python.exe`) | **Version gap:** Python 3.12 is NOT installed locally. Install Python 3.12 or use `python:3.12-slim` Docker image before Stage 1. |
| Node.js / npm | `v26.7.0` / `11.19.0` | Installed (verify Vite/Vitest compatibility during Stage 6). |
| Docker CLI | `29.9.3` (build `5457199`) | CLI installed; Docker daemon connectivity not yet verified inside sandbox. |
| Git | `2.55.0.windows.5` | Initialized on `main`, tracking `origin/main`. |

---

## Security-First Design Highlights

- Sandbox containers run **non-root**, with dropped capabilities, read-only rootfs, no privileged mode, no Docker socket, and strict CPU/memory/PID/time caps.
- **Network-layer SSRF and DNS rebinding defenses** block loopback, RFC1918/RFC6598/ULA/link-local, multicast, and cloud metadata IPs at an egress proxy that pins resolved IPs and re-validates every redirect hop.
- Downloaded files are quarantined as non-executable files and hashed — never executed.
- Missing or failed evidence is explicitly surfaced and **never** counted as proof of safety.
- No sandbox security claims are made without automated containment tests in `tests/security/`.

---

## Documentation Index

| Document | Purpose |
| --- | --- |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Live status of stages, modules, tests, and known gaps |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Detailed architecture, scan lifecycle, evidence model, and ADRs |
| [SECURITY_DESIGN.md](SECURITY_DESIGN.md) | Threat model, hardening specification, and planned security test matrix |
| [IMPLEMENTATION_LOG.md](IMPLEMENTATION_LOG.md) | Chronological milestone log |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Stage-by-stage implementation plan (Stages 0–8) |
| [docs/FOUNDATION_CHECKLIST.md](docs/FOUNDATION_CHECKLIST.md) | Stage 0 acceptance verification checklist |
| `DATABASE_DESIGN.md` | *Planned for Stage 1* (PostgreSQL schema, ERD, Alembic migrations) |
| `API_DOCUMENTATION.md` | *Planned for Stage 1–2* (OpenAPI `/api/v1` contract and error codes) |

---

## Stage-Wise Development Workflow

SafeScope is built strictly one approved stage at a time following an 11-step workflow (inspect → review → plan → implement → test → verify → document → commit summary). See [docs/ROADMAP.md](docs/ROADMAP.md) and [prompts/stage-template.md](prompts/stage-template.md).

---

## Version Control & GitHub Workflow

- **Repository URL:** https://github.com/Karthik39028/Safe-Link-Analysis-using-an-Isolated-Browser-Sandbox.git
- **Primary Branch:** `main` (tracking `origin/main`)
- **Initialization Status:** Initialized and pushed (Stage 0 baseline commit `3b2f641`).

### Milestone Workflow

```text
git status
git diff
git add <approved-files>
git diff --cached
git commit -m "<type>(<scope>): <summary>"
git push origin main
```

### Commit Naming Convention

| Prefix | Purpose |
| --- | --- |
| `feat` | New functionality |
| `fix` | Bug fixes |
| `docs` | Documentation updates |
| `test` | Test additions or updates |
| `security` | Security hardening and controls |
| `refactor` | Code restructuring without behavior change |
| `chore` | Configuration and maintenance |

Never commit `.env` files, API keys, credentials, private certificates, cookies, quarantined artifacts, or unverified changes. Never force-push or rewrite Git history.
