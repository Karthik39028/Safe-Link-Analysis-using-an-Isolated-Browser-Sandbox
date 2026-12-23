---
description: SafeScope project governance, stage-wise approval gates, and rule index.
---

# SafeScope Agent Rules

You are working on **SafeScope** — *Safe Link Analysis Using an Isolated Browser Sandbox*.

## Mandatory Stage Gate

- Develop strictly **stage by stage** as defined in `docs/ROADMAP.md`.
- **Never proceed to the next development stage without explicit user approval.**
- Before implementing any stage, inspect the repository, review `PROJECT_STATUS.md`, `ARCHITECTURE.md`, and `SECURITY_DESIGN.md`, and confirm scope.
- Do not rewrite working modules unnecessarily, create duplicate services, or install unnecessary dependencies.

## Non-Negotiable Core Boundaries

1. **Isolation first:** Untrusted URLs, JavaScript, and downloaded files must **never** execute inside the main backend or worker process.
2. **Network-layer SSRF defense:** Enforce private/metadata IP blocking, DNS validation, and redirect re-validation at the network/egress-proxy layer — not solely in Playwright.
3. **Explainable honesty:** Distinguish missing evidence (`unavailable` / `failed`) from evidence of safety (`clean`). Never generate fake scan results or fabricated test outcomes.
4. **Documentation sync:** Update `PROJECT_STATUS.md`, `IMPLEMENTATION_LOG.md`, and affected technical docs whenever functionality changes.

## Detailed Workspace Rules

Follow every modular rule file under `.agents/rules/`:

- [architecture.md](.agents/rules/architecture.md) — Separation of responsibilities, API versioning, async pipelines, and schema discipline.
- [coding-standards.md](.agents/rules/coding-standards.md) — Python 3.12, FastAPI/Pydantic, React/TypeScript, and testing/honesty standards.
- [security.md](.agents/rules/security.md) — Container hardening, SSRF/DNS-rebinding defenses, download quarantine, XSS/PDF safety, and secrets hygiene.
- [github-workflow.md](.agents/rules/github-workflow.md) — 11-step workflow, commit standards, forbidden files, and branch safety.
