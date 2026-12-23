---
description: Mandatory container isolation, SSRF/DNS-rebinding defenses, download safety, and secrets hygiene for SafeScope.
---

# SafeScope Security Rules

Security is the highest priority in SafeScope. All code changes must uphold these invariants.

## 1. Container & Process Hardening

- Run sandbox containers as a **non-root** user (`--cap-drop=ALL`, `--security-opt=no-new-privileges:true`).
- **Never** use `--privileged` Docker mode.
- **Never** mount `/var/run/docker.sock` or sensitive host directories into any sandbox or untrusted container.
- Use a read-only root filesystem with tightly bounded `noexec,nosuid,nodev` `tmpfs` directories.
- Enforce strict CPU, memory, PID, navigation, and total execution-time limits on every scan session.
- Terminate and destroy temporary browser contexts and containers immediately after each scan.

## 2. Network-Layer SSRF & DNS Rebinding Prevention

- Enforce egress controls at the **network / egress-proxy layer** — never rely solely on Playwright request interception.
- Allow only `http://` and `https://` top-level navigations; block `file://`, `ftp://`, `gopher://`, `data:`, and `javascript:` schemes.
- Resolve DNS once per connection inside the egress proxy, validate **all** resolved IPs (IPv4, IPv6, and IPv4-mapped IPv6 `::ffff:0:0/96`), and connect directly to the validated IP to defeat DNS rebinding (TOCTOU).
- Block:
  - Loopback (`127.0.0.0/8`, `::1/128`, `0.0.0.0/8`)
  - Private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) & IPv6 ULA (`fc00::/7`)
  - CGNAT RFC6598 (`100.64.0.0/10`)
  - Link-local (`169.254.0.0/16`, `fe80::/10`) & multicast/reserved ranges
  - Cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`)
- Re-validate every HTTP redirect destination before following it.

## 3. Data, Downloads & Reporting Safety

- Never execute downloaded files; quarantine them with non-executable permissions, size caps, and SHA-256 hashing only.
- Disable unnecessary browser permissions (camera, microphone, geolocation, notifications, clipboard).
- Never persist or store website credentials, cookies, or sensitive user information.
- Sanitize/escape all untrusted scan artifacts in the dashboard UI and disable remote resource fetching during PDF report generation.
- Never hardcode secrets or log credentials. Use `.env.example` templates only.

## 4. Verification Honesty

- **Never claim complete sandbox security without automated security tests and recorded evidence** in `tests/security/`.
