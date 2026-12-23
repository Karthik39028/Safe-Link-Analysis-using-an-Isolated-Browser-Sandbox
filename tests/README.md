# SafeScope Test Suite

Automated verification suite covering unit, integration, end-to-end, and security containment testing.

## Planned Tooling

- **Backend & Security:** Pytest
- **Frontend:** Vitest
- **End-to-End:** Playwright
- **API Integration:** FastAPI TestClient / httpx against isolated test database

## Directory Layout

| Path | Scope |
| --- | --- |
| `unit/` | Pure logic tests (URL normalization, pattern detection, risk scoring math, phishing heuristics) |
| `integration/` | Database migrations, API `/api/v1` contracts, Celery task orchestration, threat intel adapter mocks |
| `e2e/` | Full UI-to-API user workflows (submission, polling, dashboard views, report download) |
| `security/` | Sandbox isolation, SSRF & metadata blocking, DNS rebinding, redirect-to-private-IP, non-root, download quarantine, XSS sanitization |

## Testing Principles

- **Never fabricate passing test results.** Report exact commands, outputs, skips, and failures.
- **Distinguish missing evidence from safety:** test both positive detections and degraded/unavailable evidence paths.
- **No external attacks in tests:** security tests must use controlled local fixtures/loopback mock targets inside the test harness, never third-party malicious sites.

## Current Status

**Stage 0 (Foundation):** Directory skeleton created only. No test code implemented yet. Test implementation begins in **Stage 1**.
