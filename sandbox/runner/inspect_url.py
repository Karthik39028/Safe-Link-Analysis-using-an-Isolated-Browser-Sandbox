"""Isolated Playwright/Chromium inspection script executed inside disposable containers.

Security rules:
- Never persists cookies, passwords, or form input values.
- Never submits forms or executes downloaded files.
- Downloads are saved only into bounded non-executable tmpfs, SHA-256 hashed, and deleted.
- Forces all outbound browser traffic through the configured egress proxy.
- Emits a single structured JSON result document to stdout.
"""

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Download, Request, Response, sync_playwright

MAX_TEXT_CHARS = 4000
MAX_REQUESTS = 150
MAX_LINKS = 100
MAX_SCRIPTS = 60
MAX_FORMS = 30
MAX_ERRORS = 50
MAX_DOWNLOADS = 10


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _safe_filename(suggested: str) -> str:
    base = Path(suggested or "download.bin").name
    cleaned = "".join(ch for ch in base if ch.isalnum() or ch in "._-")
    return (cleaned or "download.bin")[:128]


def _emit(payload: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def main() -> int:
    target_url = os.environ.get("TARGET_URL", "").strip()
    proxy_url = os.environ.get("SANDBOX_PROXY_URL", "").strip() or os.environ.get(
        "HTTP_PROXY", ""
    ).strip()
    nav_timeout_ms = int(os.environ.get("NAV_TIMEOUT_MS", "20000"))
    max_redirects = int(os.environ.get("MAX_REDIRECTS", "10"))
    max_download_bytes = int(os.environ.get("MAX_DOWNLOAD_BYTES", "10485760"))
    quarantine_dir = Path(os.environ.get("QUARANTINE_DIR", "/tmp/safescope-quarantine"))

    if not target_url or not target_url.startswith(("http://", "https://")):
        _emit(
            {
                "status": "blocked",
                "error_reason": "Invalid or disallowed target URL scheme.",
            }
        )
        return 0

    quarantine_dir.mkdir(parents=True, exist_ok=True)
    initial_host = _host_of(target_url)

    redirects: list[dict[str, object]] = []
    network_requests: list[dict[str, object]] = []
    resource_domains: set[str] = set()
    browser_errors: list[str] = []
    downloads: list[dict[str, object]] = []
    blocked_egress_count = 0
    blocked_reason: str | None = None
    nav_status_code: int | None = None

    with sync_playwright() as p:
        launch_args = [
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
            "--no-first-run",
            "--disable-default-apps",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-features=TranslateUI",
        ]
        # Note: Container itself enforces --cap-drop=ALL, non-root, read-only rootfs,
        # no-new-privileges, internal Docker network, and memory/CPU/PID limits.
        browser = p.chromium.launch(
            headless=True,
            args=launch_args,
            proxy={"server": proxy_url} if proxy_url else None,
        )
        try:
            context = browser.new_context(
                ignore_https_errors=False,
                accept_downloads=True,
                permissions=[],
                viewport={"width": 1280, "height": 800},
                service_workers="block",
            )
            page = context.new_page()
            page.set_default_navigation_timeout(nav_timeout_ms)
            page.set_default_timeout(min(10000, nav_timeout_ms))

            def on_console(msg: object) -> None:
                if getattr(msg, "type", "") == "error" and len(browser_errors) < MAX_ERRORS:
                    text = str(getattr(msg, "text", ""))[:300]
                    if text:
                        browser_errors.append(f"console: {text}")

            def on_pageerror(err: Exception) -> None:
                if len(browser_errors) < MAX_ERRORS:
                    browser_errors.append(f"pageerror: {str(err)[:300]}")

            def on_response(resp: Response) -> None:
                nonlocal blocked_egress_count, blocked_reason
                req: Request = resp.request
                url = resp.url
                host = _host_of(url)
                if host:
                    resource_domains.add(host)

                proxy_block = resp.headers.get("x-safescope-block-reason")
                is_blocked = bool(proxy_block)
                if is_blocked:
                    blocked_egress_count += 1
                    if blocked_reason is None:
                        blocked_reason = proxy_block

                is_external = bool(
                    host and initial_host and host != initial_host and not host.endswith(f".{initial_host}")
                )

                if len(network_requests) < MAX_REQUESTS:
                    network_requests.append(
                        {
                            "method": req.method,
                            "url": url[:1024],
                            "domain": host[:255] if host else None,
                            "resource_type": req.resource_type[:64],
                            "status_code": resp.status,
                            "is_external": is_external,
                            "blocked": is_blocked,
                        }
                    )

                if req.is_navigation_request() and resp.status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location", "")
                    if len(redirects) < max_redirects:
                        redirects.append(
                            {
                                "hop_index": len(redirects),
                                "from_url": url[:1024],
                                "to_url": location[:1024],
                                "status_code": resp.status,
                                "resolved_ip": None,
                                "blocked": False,
                            }
                        )

            def on_download(download: Download) -> None:
                if len(downloads) >= MAX_DOWNLOADS:
                    try:
                        download.cancel()
                    except Exception:
                        pass
                    return
                safe_name = _safe_filename(download.suggested_filename)
                tmp_path: Path | None = None
                try:
                    fd, tmp_str = tempfile.mkstemp(prefix="dl_", dir=quarantine_dir)
                    os.close(fd)
                    tmp_path = Path(tmp_str).resolve()
                    q_root = quarantine_dir.resolve()
                    if q_root not in tmp_path.parents:
                        raise RuntimeError("Quarantine path escaped allowed directory.")
                    download.save_as(str(tmp_path))
                    size = tmp_path.stat().st_size
                    blocked_dl_reason: str | None = None
                    digest: str | None = None
                    if size > max_download_bytes:
                        blocked_dl_reason = f"Exceeded max download limit ({max_download_bytes} bytes)."
                    else:
                        sha = hashlib.sha256()
                        with tmp_path.open("rb") as fh:
                            for chunk in iter(lambda: fh.read(65536), b""):
                                sha.update(chunk)
                        digest = sha.hexdigest()
                    downloads.append(
                        {
                            "filename": safe_name,
                            "mime_type": None,
                            "size_bytes": size,
                            "sha256": digest,
                            "quarantined": True,
                            "blocked_reason": blocked_dl_reason,
                        }
                    )
                except Exception as exc:
                    downloads.append(
                        {
                            "filename": safe_name,
                            "mime_type": None,
                            "size_bytes": 0,
                            "sha256": None,
                            "quarantined": True,
                            "blocked_reason": f"Download capture failed ({type(exc).__name__}).",
                        }
                    )
                finally:
                    if tmp_path is not None and tmp_path.exists():
                        try:
                            tmp_path.unlink()
                        except OSError:
                            pass

            page.on("console", on_console)
            page.on("pageerror", on_pageerror)
            page.on("response", on_response)
            page.on("download", on_download)

            status = "collected"
            error_reason: str | None = None
            try:
                response = page.goto(target_url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
                if response is not None:
                    nav_status_code = response.status
                    if response.headers.get("x-safescope-block-reason"):
                        status = "blocked"
                        error_reason = response.headers.get("x-safescope-block-reason")
                page.wait_for_timeout(1200)
            except Exception as exc:
                err_name = type(exc).__name__
                err_msg = str(exc)
                if "Download is starting" in err_msg or "ERR_ABORTED" in err_msg:
                    try:
                        page.wait_for_timeout(1200)
                    except Exception:
                        pass
                    if downloads:
                        status = "collected"
                        error_reason = None
                    else:
                        status = "failed"
                        error_reason = (
                            "Download started but telemetry capture did not complete."
                            if "Download is starting" in err_msg
                            else f"Navigation error ({err_name})."
                        )
                elif "Timeout" in err_name or "timeout" in err_msg.lower():
                    status = "timed_out"
                    error_reason = "Page navigation timed out."
                elif "ERR_TUNNEL_CONNECTION_FAILED" in err_msg or blocked_reason:
                    status = "blocked"
                    error_reason = blocked_reason or "Navigation blocked by egress proxy."
                else:
                    status = "failed"
                    error_reason = f"Navigation error ({err_name})."

            final_url = page.url or target_url
            page_title = ""
            page_text = ""
            forms: list[dict[str, object]] = []
            external_links: list[str] = []
            script_sources: list[str] = []

            if status in ("collected", "timed_out"):
                try:
                    page_title = (page.title() or "")[:512]
                except Exception:
                    page_title = ""
                try:
                    page_text = str(
                        page.evaluate(
                            f"(document.body ? document.body.innerText : '').slice(0, {MAX_TEXT_CHARS})"
                        )
                        or ""
                    )[:MAX_TEXT_CHARS]
                except Exception:
                    page_text = ""
                try:
                    forms = page.evaluate(
                        """(maxForms) => {
                          return Array.from(document.forms).slice(0, maxForms).map(form => {
                            const inputs = Array.from(form.elements || []);
                            const inputTypes = inputs.map(el => (el.type || el.tagName || '').toLowerCase());
                            const hasPassword = inputTypes.includes('password');
                            return {
                              action: (form.getAttribute('action') || '').slice(0, 512),
                              method: (form.getAttribute('method') || 'get').toLowerCase(),
                              input_count: inputs.length,
                              has_password_input: hasPassword,
                              has_email_input: inputTypes.includes('email'),
                            };
                          });
                        }""",
                        MAX_FORMS,
                    )
                except Exception:
                    forms = []
                try:
                    raw_links = page.evaluate(
                        """(maxLinks) => {
                          return Array.from(document.querySelectorAll('a[href]'))
                            .slice(0, maxLinks)
                            .map(a => a.href || '');
                        }""",
                        MAX_LINKS,
                    )
                    final_host = _host_of(final_url)
                    for link in raw_links:
                        lh = _host_of(link)
                        if lh and final_host and lh != final_host and not lh.endswith(f".{final_host}"):
                            external_links.append(link[:512])
                except Exception:
                    external_links = []
                try:
                    script_sources = page.evaluate(
                        """(maxScripts) => {
                          return Array.from(document.querySelectorAll('script[src]'))
                            .slice(0, maxScripts)
                            .map(s => s.src || '');
                        }""",
                        MAX_SCRIPTS,
                    )
                except Exception:
                    script_sources = []

            # Mark redirect hop blocked if proxy rejected final hop
            if status == "blocked" and redirects:
                redirects[-1]["blocked"] = True

            # Record any external resource domains discovered in links/scripts
            ext_domains = sorted(
                {
                    d
                    for d in resource_domains
                    if d and initial_host and d != initial_host and not d.endswith(f".{initial_host}")
                }
            )[:50]

            residual_files = 0
            try:
                residual_files = sum(1 for _ in quarantine_dir.iterdir())
            except OSError:
                residual_files = -1

            _emit(
                {
                    "status": status,
                    "error_reason": error_reason,
                    "final_url": final_url[:2048],
                    "http_status_code": nav_status_code,
                    "page_title": page_title,
                    "page_text": page_text,
                    "forms": forms,
                    "external_links": external_links[:MAX_LINKS],
                    "script_sources": script_sources[:MAX_SCRIPTS],
                    "external_domains": ext_domains,
                    "redirects": redirects,
                    "network_requests": network_requests,
                    "browser_errors": browser_errors,
                    "downloads": downloads,
                    "blocked_egress_count": blocked_egress_count,
                    "quarantine_residual_files": residual_files,
                }
            )
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
