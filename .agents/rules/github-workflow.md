---
description: Stage-wise development workflow, GitHub hygiene, commit rules, and forbidden files for SafeScope.
---

# SafeScope GitHub & Workflow Rules

## 11-Step Stage Workflow

Execute every approved stage in this order:

1. Understand the assigned stage.
2. Inspect the existing repository.
3. Review existing architecture and code.
4. Prepare an implementation plan.
5. Identify files to create or modify.
6. Implement the assigned functionality.
7. Write appropriate automated tests.
8. Execute tests and verify functionality.
9. Fix identified issues.
10. Update technical documentation (`PROJECT_STATUS.md`, `IMPLEMENTATION_LOG.md`, and affected docs).
11. Prepare a Git commit summary.

Do **not** proceed to the next stage without explicit user approval.

## Repository & Commit Requirements

- **GitHub Repository:** `Safe-Link-Analysis-using-an-Isolated-Browser-Sandbox`
- **Repository URL:** `https://github.com/Karthik39028/Safe-Link-Analysis-using-an-Isolated-Browser-Sandbox.git`
- **Primary Branch:** `main` (tracking `origin/main`)
- **Initialization Status:** Initialized and connected to `origin/main` (Stage 0 baseline commit `3b2f641`).

### Standard Milestone Workflow

```text
git status
git diff
git add <approved-files>
git diff --cached
git commit -m "<prefix>(<scope>): <summary>"
git push origin main
```

### Commit Prefixes

- `feat:` New functionality
- `fix:` Bug fixes
- `docs:` Documentation
- `test:` Testing
- `security:` Security improvements
- `refactor:` Code restructuring
- `chore:` Configuration and maintenance

### Safety Rules

- Every completed, verified milestone must include:
  - A meaningful commit message following the prefix convention above.
  - Updated documentation (`PROJECT_STATUS.md`, `IMPLEMENTATION_LOG.md`, and affected docs).
  - A clear list of created/modified files.
  - Actual test/verification results.
  - A concise summary of completed functionality.
- Never embed credentials inside the remote URL.
- **Never** automatically commit or push changes unless explicitly asked by the user.
- **Never** push unverified code or commit when sensitive information is detected.
- **Never** force-push, reset, amend existing commits, or rewrite existing Git history.

## Forbidden Files (Never Commit)

- `.env` and local environment files (only `.env.example` templates are allowed)
- API keys, passwords, tokens, and database credentials
- Private keys and certificates (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.crt`)
- Browser cookies, HAR captures, and quarantined downloads
- Sensitive or live investigation data and generated PDF reports
