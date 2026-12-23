# SafeScope Documentation Index

Central index for all technical, architectural, security, and planning documentation.

## Root Documents

- [README.md](../README.md) — Project overview, core modules, stack, repository layout, and setup notes.
- [PROJECT_STATUS.md](../PROJECT_STATUS.md) — Current stage, module progress, known issues, testing status, and next milestone.
- [ARCHITECTURE.md](../ARCHITECTURE.md) — System architecture, separation of responsibilities, scan lifecycle, evidence model, and ADRs.
- [SECURITY_DESIGN.md](../SECURITY_DESIGN.md) — Threat model, trust boundaries, container hardening, SSRF/DNS-rebinding defenses, and planned security verification matrix.
- [IMPLEMENTATION_LOG.md](../IMPLEMENTATION_LOG.md) — Chronological engineering log of verified milestones.

## Planning & Governance (`docs/`)

- [DATABASE_DESIGN.md](../DATABASE_DESIGN.md) — PostgreSQL schema, Mermaid ERD, constraints, JSONB/enum strategy, and Alembic workflow (Stage 1B).
- [ROADMAP.md](ROADMAP.md) — Official hackathon stage-wise roadmap (Stages 0–8), deployment-first invariants, and delivery checklist.
- [FOUNDATION_CHECKLIST.md](FOUNDATION_CHECKLIST.md) — Acceptance checklist and verification record for Stage 0.

## Planned Documents (Deferred per ADR-005)

- `API_DOCUMENTATION.md` — Scheduled alongside full `/api/v1` scan endpoints in Stage 3.
