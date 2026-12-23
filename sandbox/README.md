# SafeScope Isolated Browser Sandbox

Independent execution environment for safely inspecting suspicious URLs with **Playwright** and **Chromium** inside hardened **Docker** containers.

## Directory Structure

| Path | Responsibility |
| --- | --- |
| `docker/` | Hardened container image definitions, non-root entrypoint, seccomp profiles |
| `network/` | Controlled egress proxy with DNS pinning, SSRF deny-lists, and redirect hop re-validation |
| `runner/` | Ephemeral Playwright/Chromium runner, behaviour monitoring, download quarantine & screenshot capture |

## Mandatory Security Controls

- Run as a **non-root** user with `--cap-drop=ALL` and `--security-opt=no-new-privileges:true`.
- **Never** run in privileged Docker mode.
- **Never** mount `/var/run/docker.sock` or sensitive host directories.
- Enforce read-only root filesystem with bounded `noexec,nosuid,nodev` `tmpfs` mounts.
- Enforce strict CPU, memory, PID, navigation, and total execution-time limits.
- Block loopback, private RFC1918/RFC6598/ULA/link-local, multicast, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) at the **network layer** (not solely via Playwright hooks).
- Validate DNS resolution and every redirect destination to prevent SSRF and DNS rebinding (TOCTOU).
- Quarantine downloads as non-executable files (bounded size, SHA-256 hash only — never execute).
- Do not persist browser cookies, credentials, or session state across scans.
- Terminate and clean up ephemeral containers/contexts after every scan.

## Current Status

**Stage 0 (Foundation):** Directory skeleton and `.env.example` created only. No Dockerfiles or Playwright scripts implemented yet. Planned for **Stage 3**, with containment tests in `tests/security/`.
