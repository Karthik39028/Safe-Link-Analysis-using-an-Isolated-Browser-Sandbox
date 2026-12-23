"""Launches and cleans up disposable hardened Playwright/Chromium Docker containers."""

import json
import subprocess
from dataclasses import dataclass, field
from uuid import uuid4

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.models.scan import EvidenceCollectionStatus

logger = get_logger("sandbox_orchestrator")


@dataclass(slots=True)
class SandboxResult:
    """Normalized behavioural inspection result emitted by a sandbox container."""

    status: EvidenceCollectionStatus
    final_url: str | None = None
    http_status_code: int | None = None
    page_title: str | None = None
    page_text: str | None = None
    forms: list[dict[str, object]] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)
    script_sources: list[str] = field(default_factory=list)
    external_domains: list[str] = field(default_factory=list)
    redirects: list[dict[str, object]] = field(default_factory=list)
    network_requests: list[dict[str, object]] = field(default_factory=list)
    browser_errors: list[str] = field(default_factory=list)
    downloads: list[dict[str, object]] = field(default_factory=list)
    blocked_egress_count: int = 0
    error_reason: str | None = None
    timed_out: bool = False
    container_name: str | None = None
    cleanup_confirmed: bool = False


class SandboxManager:
    """Orchestrates ephemeral isolated browser containers with forced egress proxy."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def build_docker_command(self, target_url: str, container_name: str) -> list[str]:
        """Build hardened `docker create` argument vector (attach-free; never uses shell=True)."""
        s = self._settings
        proxy = s.SANDBOX_EGRESS_PROXY_URL
        return [
            "docker",
            "create",
            "--name",
            container_name,
            "--user",
            "10001:10001",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--memory={s.SANDBOX_MEMORY_LIMIT}",
            f"--memory-swap={s.SANDBOX_MEMORY_LIMIT}",
            f"--cpus={s.SANDBOX_CPU_LIMIT}",
            f"--pids-limit={s.SANDBOX_PIDS_LIMIT}",
            "--network",
            s.SANDBOX_NETWORK,
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=128m",
            "--tmpfs",
            "/dev/shm:rw,noexec,nosuid,nodev,size=128m",
            "--tmpfs",
            "/home/safescope:rw,noexec,nosuid,nodev,size=64m",
            "-e",
            f"TARGET_URL={target_url}",
            "-e",
            f"SANDBOX_PROXY_URL={proxy}",
            "-e",
            f"HTTP_PROXY={proxy}",
            "-e",
            f"HTTPS_PROXY={proxy}",
            "-e",
            "NO_PROXY=",
            "-e",
            f"NAV_TIMEOUT_MS={s.SANDBOX_NAVIGATION_TIMEOUT_MS}",
            "-e",
            f"MAX_REDIRECTS={s.SANDBOX_MAX_REDIRECTS}",
            "-e",
            f"MAX_DOWNLOAD_BYTES={s.SANDBOX_MAX_DOWNLOAD_BYTES}",
            s.SANDBOX_IMAGE,
        ]

    def _cleanup_container(self, container_name: str) -> bool:
        try:
            subprocess.run(
                ["docker", "kill", container_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return True
        except Exception as exc:
            logger.warning(
                "Sandbox cleanup command raised error",
                extra={
                    "context": {
                        "container": container_name,
                        "error_type": type(exc).__name__,
                    }
                },
            )
            return False

    def inspect_url(self, target_url: str) -> SandboxResult:
        """Execute a disposable sandbox container via attach-free create/start/wait/logs/rm."""
        if not self._settings.SANDBOX_ENABLED:
            return SandboxResult(
                status=EvidenceCollectionStatus.UNAVAILABLE,
                error_reason="Browser sandbox execution is disabled by configuration.",
                cleanup_confirmed=True,
            )

        container_name = f"safescope-scan-{uuid4().hex[:12]}"
        create_cmd = self.build_docker_command(target_url, container_name)
        timeout = self._settings.SANDBOX_MAX_EXECUTION_SECONDS

        logger.info(
            "Launching isolated sandbox container",
            extra={"context": {"container": container_name, "timeout_seconds": timeout}},
        )

        cleanup_ok = False
        exit_code = 1
        stdout_text = ""
        stderr_text = ""
        try:
            create_proc = subprocess.run(
                create_cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if create_proc.returncode != 0:
                err_hint = (create_proc.stderr or "").strip()[:300]
                logger.warning(
                    "Sandbox container creation failed",
                    extra={
                        "context": {
                            "container": container_name,
                            "exit_code": create_proc.returncode,
                            "stderr_preview": err_hint,
                        }
                    },
                )
                return SandboxResult(
                    status=EvidenceCollectionStatus.FAILED,
                    error_reason=f"Sandbox creation failed with exit code {create_proc.returncode}.",
                    container_name=container_name,
                    cleanup_confirmed=cleanup_ok,
                )

            start_proc = subprocess.run(
                ["docker", "start", container_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if start_proc.returncode != 0:
                err_hint = (start_proc.stderr or "").strip()[:300]
                logger.warning(
                    "Sandbox container start failed",
                    extra={
                        "context": {
                            "container": container_name,
                            "exit_code": start_proc.returncode,
                            "stderr_preview": err_hint,
                        }
                    },
                )
                return SandboxResult(
                    status=EvidenceCollectionStatus.FAILED,
                    error_reason=f"Sandbox start failed with exit code {start_proc.returncode}.",
                    container_name=container_name,
                    cleanup_confirmed=cleanup_ok,
                )

            wait_proc = subprocess.run(
                ["docker", "wait", container_name],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            try:
                exit_code = int((wait_proc.stdout or "").strip().splitlines()[-1])
            except (ValueError, IndexError):
                exit_code = wait_proc.returncode

            logs_proc = subprocess.run(
                ["docker", "logs", container_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            stdout_text = logs_proc.stdout or ""
            stderr_text = logs_proc.stderr or ""
        except subprocess.TimeoutExpired:
            logger.warning(
                "Sandbox container timed out",
                extra={"context": {"container": container_name}},
            )
            cleanup_ok = self._cleanup_container(container_name)
            return SandboxResult(
                status=EvidenceCollectionStatus.FAILED,
                timed_out=True,
                error_reason=f"Sandbox container exceeded execution limit ({timeout}s).",
                container_name=container_name,
                cleanup_confirmed=cleanup_ok,
            )
        except FileNotFoundError:
            return SandboxResult(
                status=EvidenceCollectionStatus.UNAVAILABLE,
                error_reason="Docker CLI is not available to launch the isolated sandbox.",
                container_name=container_name,
                cleanup_confirmed=True,
            )
        except Exception as exc:
            cleanup_ok = self._cleanup_container(container_name)
            return SandboxResult(
                status=EvidenceCollectionStatus.FAILED,
                error_reason=f"Sandbox launch error ({type(exc).__name__}).",
                container_name=container_name,
                cleanup_confirmed=cleanup_ok,
            )
        finally:
            if not cleanup_ok:
                cleanup_ok = self._cleanup_container(container_name)

        raw_lines = [line.strip() for line in stdout_text.splitlines() if line.strip()]
        if not raw_lines:
            err_hint = stderr_text.strip()[:300]
            logger.warning(
                "Sandbox produced no JSON output",
                extra={
                    "context": {
                        "container": container_name,
                        "exit_code": exit_code,
                        "stderr_preview": err_hint,
                    }
                },
            )
            return SandboxResult(
                status=EvidenceCollectionStatus.FAILED,
                error_reason=f"Sandbox exited with code {exit_code} without telemetry output.",
                container_name=container_name,
                cleanup_confirmed=cleanup_ok,
            )

        try:
            payload = json.loads(raw_lines[-1])
        except json.JSONDecodeError:
            return SandboxResult(
                status=EvidenceCollectionStatus.FAILED,
                error_reason="Sandbox returned invalid JSON telemetry.",
                container_name=container_name,
                cleanup_confirmed=cleanup_ok,
            )

        raw_status = str(payload.get("status") or "failed").lower()
        timed_out = raw_status == "timed_out"
        status_map = {
            "collected": EvidenceCollectionStatus.COLLECTED,
            "blocked": EvidenceCollectionStatus.BLOCKED,
            "timed_out": EvidenceCollectionStatus.FAILED,
            "failed": EvidenceCollectionStatus.FAILED,
            "unavailable": EvidenceCollectionStatus.UNAVAILABLE,
        }
        collection_status = status_map.get(raw_status, EvidenceCollectionStatus.FAILED)

        return SandboxResult(
            status=collection_status,
            final_url=payload.get("final_url"),
            http_status_code=payload.get("http_status_code"),
            page_title=payload.get("page_title"),
            page_text=payload.get("page_text"),
            forms=list(payload.get("forms") or []),
            external_links=list(payload.get("external_links") or []),
            script_sources=list(payload.get("script_sources") or []),
            external_domains=list(payload.get("external_domains") or []),
            redirects=list(payload.get("redirects") or []),
            network_requests=list(payload.get("network_requests") or []),
            browser_errors=list(payload.get("browser_errors") or []),
            downloads=list(payload.get("downloads") or []),
            blocked_egress_count=int(payload.get("blocked_egress_count") or 0),
            error_reason=payload.get("error_reason"),
            timed_out=timed_out,
            container_name=container_name,
            cleanup_confirmed=cleanup_ok,
        )
