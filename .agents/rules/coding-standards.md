---
description: Python 3.12, TypeScript/React, logging, and testing quality standards for SafeScope.
---

# SafeScope Coding Standards

## Python (Backend & Sandbox)

- Target **Python 3.12** compatibility across backend and container images.
- Add **type hints** on all functions, methods, and return types.
- Use **Pydantic v2** schemas for API requests, responses, configuration, and structured evidence payloads.
- Follow modular service architecture; keep API routers thin and business logic in service modules.
- Use explicit, typed exception handling with contextual error messages; never swallow exceptions silently with bare `except:`.
- Use FastAPI dependency injection (`Depends`) for database sessions, settings, and service dependencies.
- Never log secrets, API keys, authorization headers, database passwords, cookies, or submitted website credentials.

## TypeScript & React (Frontend)

- Avoid unnecessary `any`; define explicit interfaces/types under `frontend/src/types/`.
- Keep API calls strictly inside `frontend/src/api/` (separate from UI components).
- Build small, reusable components with clear prop contracts.
- Implement explicit **loading**, **empty**, and **error** states for every data-fetching view.
- Never embed secrets in `VITE_*` variables.
- Never render untrusted page titles, DOM excerpts, URLs, or headers as raw HTML.

## General Quality & Integrity

- Write readable, focused code with meaningful names and consistent formatting.
- Do not leave critical functionality as `TODO` stubs or fake/simulated implementations.
- Write automated tests (Pytest, Vitest, Playwright, security tests) for core business logic and security controls.
- **Never fabricate successful test results.** Always execute tests and report exact outcomes (passes, failures, skips, and untested items).
