# SafeScope Security Design

**Status:** Implemented & Partially Verified (Stages 0–6) — Core SSRF, egress proxy, container hardening, DNS-rebinding, redirect-to-metadata, download quarantine design, and React XSS escaping controls are implemented. Automated and live Docker verification results are recorded in Section 8 below. PDF report generation (`SEC-11`) is **not implemented** yet.

---

## 1. Security Philosophy

SafeScope handles **actively hostile, untrusted input** by design. Security controls must:
- Enforce **least privilege** and **defense in depth** across process, container, network, and application layers.
- Fail **closed** (deny egress, reject ambiguous targets, abort on resource spikes).
- Separate **untrusted browser execution** from trusted control-plane credentials and databases.
- Never claim complete sandbox security without repeatable test evidence.

---

## 2. Threat Model

| Threat | Attack Vector | Target Impact | Primary Mitigations |
| --- | --- | --- | --- |
| **Browser/Renderer Compromise** | Zero-day or memory corruption in Chromium processing attacker HTML/JS/media | Escape into host OS or backend control plane | Ephemeral non-root container, `--cap-drop=ALL`, seccomp, read-only rootfs, no Docker socket, no sensitive mounts |
| **SSRF (Server-Side Request Forgery)** | Submitting `http://127.0.0.1`, RFC1918 LAN IPs, `http://169.254.169.254`, or internal Docker service hostnames | Access to internal services, Redis/Postgres, or cloud IAM metadata | Network-layer egress proxy deny-lists + isolated internal Docker network + pre-flight URL validation |
| **DNS Rebinding (TOCTOU)** | Domain resolves to a public IP during validation, then swaps to `127.0.0.1` or `169.254.169.254` on browser connect | Bypass of URL-only SSRF validation | Single DNS resolution inside egress proxy; validate all IPs; connect directly to the validated pinned IP |
| **Redirect-to-Private-IP** | Public URL returns `302 Found` pointing to `http://169.254.169.254` or `file:///etc/passwd` | Bypass of initial URL check via redirect chain | Proxy & runner re-validate scheme and resolved IP on **every** redirect hop; hard `MAX_REDIRECTS` cap |
| **Non-HTTP Scheme Abuse** | `file://`, `ftp://`, `gopher://`, `data:`, `javascript:` top-level navigation | Local file read or protocol smuggling | Strict allow-list: only `http://` and `https://` allowed for top-level navigation and outbound proxy requests |
| **Malicious Downloads** | Drive-by executable, script, or archive dropped during page load | Malware execution inside container or host | Intercept downloads to bounded `noexec,nosuid,nodev` quarantine; compute SHA-256 metadata only; never execute |
| **Resource Exhaustion (DoS)** | Infinite JS loops, fork bombs, memory bombs, giant downloads/screenshots | Host degradation or denial of scanning service | CPU quota, RAM limit, PIDs limit, navigation & total execution timeouts, download & screenshot size caps |
| **Credential / Data Leakage** | Phishing pages, cookies, or user-submitted URLs with sensitive query tokens | Exposing secrets or session data across scans | Fresh ephemeral browser context per scan, no cookie persistence, never log credentials/secrets, redacted logs |
| **Docker API / Socket Abuse** | Compromised worker attempting `exec`, `attach`, `archive`, privileged containers, or host/socket bind mounts | Container escape or control-plane takeover | Narrow stdlib `safescope-docker-gateway` enforcing exact method/path allow-list, pinned image/network/user, hardened create-payload invariants, `read_only`, `cap_drop=ALL`, isolated `docker_control` network |
| **Dashboard XSS / Injection** | Attacker puts `<script>` or HTML payloads in `<title>`, redirect URLs, headers, or DOM text | Script execution in analyst's browser | React auto-escaping, strict CSP, no `dangerouslySetInnerHTML`, URL scheme allow-listing for clickable links |
| **PDF Report SSRF / XSS** | Malicious HTML/image URLs embedded during forensic PDF export | Server-side file read or internal request from PDF renderer | Strict HTML sanitization + disable external network loading and local file access in PDF generator |

---

## 3. Trust Boundaries

```text
[Analyst Browser]
       │  (Untrusted client input; strict Auth/CORS/CSP planned)
       ▼
[Frontend Static App]
       │  (REST JSON over /api/v1; Pydantic validation)
       ▼
[Backend API + Celery Worker + PostgreSQL + Redis]   ◄── TRUSTED CONTROL PLANE
       │  (Strict job schema; NO credentials passed into sandbox)
       ▼
[Sandbox Orchestrator]
       │  (Spawns ephemeral container with hardened flags)
       ▼
[Isolated Browser Sandbox Container]                 ◄── UNTRUSTED EXECUTION ZONE
       │  (Isolated Docker network; NO direct internet route)
       ▼
[Hardened Egress Proxy]                              ◄── NETWORK ENFORCEMENT BOUNDARY
       │  (DNS pinning + IPv4/IPv6 deny-lists + scheme/redirect checks)
       ▼
[Public Internet]
```

**Key Invariant:** The sandbox container receives **zero** database credentials, Redis URLs, Threat Intelligence API keys, or backend secrets.

---

## 4. Container Hardening Specification (Stage 3 Target)

Every sandbox container launched in Stage 3 must satisfy:

- **Non-root execution:** Dedicated unprivileged UID/GID inside image (e.g., `10001:10001`).
- **No privileged mode:** `--privileged` is strictly forbidden.
- **No Docker socket:** `/var/run/docker.sock` must never be mounted inside sandbox or API-facing containers.
- **No sensitive host mounts:** No mounting of host home directories, `/etc`, `/proc`, `/var`, or workspace source trees.
- **Capabilities:** `--cap-drop=ALL` with `--security-opt=no-new-privileges:true`.
- **Filesystem:** Read-only root filesystem (`--read-only`) with tightly bounded writable `tmpfs` mounts (`/tmp`, quarantine dir) configured with `noexec,nosuid,nodev`.
- **Syscall filtering:** Custom or hardened default Docker seccomp profile; document any Chromium sandbox flags carefully (never disable Chromium isolation without compensating kernel-level isolation and explicit justification).
- **Resource limits:**
  - Memory cap (default `1024 MB`, swap disabled or capped)
  - CPU quota (default `1.0` core)
  - PIDs limit (default `128`)
  - Hard navigation timeout (`20s`) and total execution timeout (`30s` sandbox / `45s` orchestrator kill)
- **Ephemeral lifecycle:** Remove container and temporary volumes immediately after telemetry extraction or timeout (`--rm` + explicit orchestrator cleanup watchdog).

---

## 5. Network-Layer SSRF & DNS Rebinding Controls

Playwright URL hooks are treated strictly as **secondary telemetry/UX controls**, never as the security boundary. Enforcement lives at the network layer:

1. **No direct egress route:** Sandbox containers attach exclusively to an isolated internal Docker network whose only reachable outbound target is the hardened egress proxy.
2. **Pre-flight & proxy scheme check:** Only `http` and `https` allowed; reject `file`, `ftp`, `gopher`, `dict`, `data`, `javascript`, and arbitrary TCP ports beyond configured web ports.
3. **DNS resolution & pinning:**
   - Resolve target hostname once inside the egress proxy.
   - Inspect **every** returned A and AAAA record.
   - Reject IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) that unwrap to blocked IPv4 ranges.
   - Connect directly to the validated numeric IP (preserving TLS SNI / HTTP `Host` header) so a subsequent DNS lookup cannot rebind to an internal IP.
4. **Comprehensive IP Deny-List:**
   - Loopback: `127.0.0.0/8`, `::1/128`, `0.0.0.0/8`
   - Private networks (RFC1918): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
   - Shared address space / CGNAT (RFC6598): `100.64.0.0/10`
   - Link-local: `169.254.0.0/16`, `fe80::/10`
   - IPv6 unique local (ULA): `fc00::/7`
   - Multicast, documentation, and reserved ranges (`224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`, etc.)
   - Cloud metadata hostnames & IPs: `169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`
5. **Redirect chain enforcement:** Every `3xx` redirect target passes through the same scheme, DNS resolution, deny-list, and pinning check before the connection proceeds. Exceeding `SANDBOX_MAX_REDIRECTS` terminates the scan with explicit evidence.
6. **Non-HTTP leak prevention:** Block direct DNS egress from the browser container, disable WebRTC ICE/STUN leaks, and block raw outbound UDP/TCP.

---

## 6. Browser, Download & Evidence Safety

- **Browser permissions denied:** camera, microphone, geolocation, notifications, clipboard read/write, MIDI, payment handlers.
- **No persistent state:** fresh incognito-like context per scan; cookies, `localStorage`, and IndexedDB are discarded after analysis.
- **Download quarantine:** intercept all downloads, enforce `SANDBOX_MAX_DOWNLOAD_BYTES`, write only into `noexec` quarantine storage, record filename (sanitized), MIME type, byte size, and SHA-256 hash — **never execute** or auto-preview downloaded payloads.
- **No credential capture:** do not submit credentials into detected forms or retain sensitive form inputs.
- **Log hygiene:** redact authorization headers, API keys, passwords, and sensitive query parameters before logging or storing reports.

---

## 7. Secret Management & Data Hygiene

- Secrets live strictly in local `.env` files (ignored by `.gitignore`) or deployment secret stores.
- Only `.env.example` templates with empty keys or `CHANGE_ME_LOCAL_DEV_ONLY` placeholders are committed.
- Browser cookies, HAR captures, quarantined downloads, evidence folders, and generated PDF reports are excluded via `.gitignore`.
- Frontend `VITE_*` variables must never contain secrets.

---

## 8. Planned Security Verification Test Matrix

All controls below must have automated verification in `tests/security/` before claiming enforcement:

| Test ID | Verification Scenario | Target Stage | Status |
| --- | --- | --- | --- |
| SEC-01 | Reject non-HTTP(S) schemes (`file://`, `ftp://`, `gopher://`, `javascript:`) | Stage 2 & 3 | **Verified** (`tests/security/test_ssrf_and_egress.py` + `test_url_intelligence.py`) |
| SEC-02 | Block loopback (`127.0.0.1`, `[::1]`, `localhost`) at both API and egress proxy | Stage 2 & 3 | **Verified** (unit tests + live proxy `403` probe) |
| SEC-03 | Block RFC1918, CGNAT, link-local, ULA, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) | Stage 2 & 3 | **Verified** (unit tests + live proxy `403` probe) |
| SEC-04 | Block cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) | Stage 3 | **Verified** (unit tests + live proxy `403` + live Chromium 302 redirect E2E block) |
| SEC-05 | Defeat simulated DNS rebinding (public IP on check 1 → loopback on check 2) | Stage 3 | **Verified** (unit tests proving single DNS resolution + IP pinning in `sandbox/network/policy.py` and `backend/.../network_policy.py`) |
| SEC-06 | Block HTTP `302` redirect from public mock server to private/metadata IP | Stage 3 | **Verified** (live Playwright Chromium E2E Scan 2: `302` to `169.254.169.254` blocked `403` with `X-SafeScope-Block-Reason: cloud_metadata_endpoint`) |
| SEC-07 | Verify sandbox container runs non-root, no Docker socket, read-only rootfs, dropped caps | Stage 3 | **Verified** (live container check: `UID=10001`, `NO_DOCKER_SOCK=OK`, `ROOTFS_READONLY=OK`; direct proxy bypass blocked to `1.1.1.1:80`, `safescope-postgres:5432`, `safescope-redis:6379`) |
| SEC-08 | Verify CPU, memory, PID, and execution-time limits terminate runaway test pages | Stage 3 | **Verified** (cgroup v2 caps, OOM exit `137`, PID fork block `errno=11`, CPU throttling `nr_throttled=21/22`, timeout `6.33s` + `cleanup_confirmed=true`, backend `200 OK` during/after timeout & recovery scan `200`) |
| SEC-09 | Verify malicious/oversized download is quarantined as non-executable and never executed | Stage 3 | **Verified** (`noexec,nosuid,nodev` `/tmp` mount, `os.execv` denied `PermissionError errno=13`, live direct & meta-refresh `harmless_probe.exe` `44B` captured with exact SHA-256 `b6f8d905...`, flagged `high 54/100`, `quarantine_residual_files=0`) |
| SEC-10 | Verify dashboard escapes malicious `<title>`, URLs, and headers without XSS | Stage 6 | **Verified** (React auto-escaping, zero `dangerouslySetInnerHTML`, `safeExternalUrl()` scheme allow-list, Vitest XSS assertion) |
| SEC-11 | Verify PDF generator disables external network fetches and local file inclusion | Stage 7 | **Not Implemented** (PDF export deferred optional module) |
| SEC-12 | Verify narrow Docker API gateway denies `exec`, `attach`, `archive`, privileged create, bind mounts, and non-scan containers | Stage 7 | **Verified** (`68` unit tests in `tests/security/test_docker_gateway.py` + `22/22` live `403` denials + live attach-free `SandboxManager` scan through gateway) |
