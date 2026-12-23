# SafeScope Stage Execution Prompt Template

Use this template when initiating a new development stage.

## Stage Assignment

- **Stage Number & Name:** `<e.g., Stage 1: Core Backend Scaffold & Database Design>`
- **Target Module(s):** `<e.g., Foundation / Module 1>`
- **Approved Scope:** `<Explicit list of what is IN scope>`
- **Out of Scope:** `<Explicit list of what must NOT be modified or built>`

## Mandatory Workflow

1. Understand the assigned stage and verify prerequisites in `docs/ROADMAP.md` and `PROJECT_STATUS.md`.
2. Inspect the existing repository structure and relevant files.
3. Review existing architecture (`ARCHITECTURE.md`), security design (`SECURITY_DESIGN.md`), and workspace rules (`AGENTS.md`, `.agents/rules/`).
4. Prepare a clear implementation plan.
5. List the exact files to be created or modified.
6. Implement only the approved stage functionality.
7. Write automated unit, integration, and/or security tests matching the stage acceptance criteria.
8. Execute tests and verify actual behavior (never fabricate results).
9. Fix any identified defects and re-verify.
10. Update documentation (`PROJECT_STATUS.md`, `IMPLEMENTATION_LOG.md`, and affected design docs).
11. Provide a concise Git commit summary (do NOT commit or push unless explicitly requested).

## Guardrails

- Do not proceed to the next stage without explicit approval.
- Do not introduce unnecessary dependencies or duplicate services.
- Do not leave critical functionality as TODOs or fake/simulated implementations.
- Do not claim sandbox security without verified automated tests.
- Never commit secrets, `.env` files, certificates, cookies, or sensitive investigation data.
