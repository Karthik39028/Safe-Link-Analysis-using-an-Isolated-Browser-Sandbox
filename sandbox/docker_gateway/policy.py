"""Strict allow-list policy engine for the SafeScope Docker API gateway.

Zero third-party dependencies so the gateway image stays minimal.
Enforces method, path, container-name/ID scoping, and hardened container-create
payload invariants before forwarding any request to /var/run/docker.sock.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

_API_VERSION_RE = re.compile(r"^/v\d+\.\d+(?=/|$)")
_SAFE_NAME_RE = re.compile(r"^safescope-scan-[a-f0-9]{8,32}$")
_CONTAINER_ID_RE = re.compile(r"^[a-f0-9]{12,64}$")

_DENIED_PREFIXES = (
    "/networks",
    "/volumes",
    "/info",
    "/events",
    "/build",
    "/commit",
    "/auth",
    "/swarm",
    "/services",
    "/nodes",
    "/secrets",
    "/configs",
    "/plugins",
    "/system",
    "/tasks",
    "/distribution",
    "/session",
    "/grpc",
)


class GatewayPolicyError(Exception):
    """Raised when a Docker API request violates the gateway allow-list."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class GatewayConfig:
    """Immutable allow-list constraints enforced on every Docker API call."""

    allowed_image: str = "safescope-sandbox:latest"
    allowed_network: str = "safescope_sandbox_internal"
    allowed_user: str = "10001:10001"
    max_memory_bytes: int = 2 * 1024 * 1024 * 1024  # 2 GiB
    max_pids: int = 512
    name_prefix: str = "safescope-scan-"


def normalize_docker_path(raw_path: str) -> tuple[str, dict[str, list[str]]]:
    """Normalize URL path (strip API version prefix) and reject traversal."""
    split = urlsplit(raw_path)
    path = split.path or "/"

    # Reject encoded or literal traversal and double slashes
    lower_raw = path.lower()
    if "%2e" in lower_raw or ".." in path or "//" in path or "\\" in path or "%5c" in lower_raw:
        raise GatewayPolicyError("path_traversal_denied")

    # Reject encoded slashes inside single segments to prevent regex smuggling
    if "%2f" in lower_raw:
        # Allow %2f only inside image names? Wait: safescope-sandbox:latest has no slash.
        # Denying encoded slashes altogether is fail-closed and prevents route confusion.
        raise GatewayPolicyError("encoded_slash_denied")

    stripped = _API_VERSION_RE.sub("", path)
    if not stripped:
        stripped = "/"
    if not stripped.startswith("/"):
        stripped = f"/{stripped}"

    query = parse_qs(split.query, keep_blank_values=True)
    return stripped, query


def _is_allowed_container_name(name: str, config: GatewayConfig) -> bool:
    return name.startswith(config.name_prefix) and bool(_SAFE_NAME_RE.match(name))


def _is_allowed_container_ref(
    ref: str, config: GatewayConfig, tracked_ids: frozenset[str]
) -> bool:
    if _is_allowed_container_name(ref, config):
        return True
    return bool(_CONTAINER_ID_RE.match(ref)) and ref in tracked_ids


def _validate_tmpfs(tmpfs: object) -> None:
    if tmpfs is None:
        return
    if not isinstance(tmpfs, dict):
        raise GatewayPolicyError("invalid_tmpfs_spec")
    for mount_path, opts in tmpfs.items():
        if not isinstance(mount_path, str) or not isinstance(opts, str):
            raise GatewayPolicyError("invalid_tmpfs_entry")
        tokens = {tok.strip().lower() for tok in opts.split(",") if tok.strip()}
        for required in ("noexec", "nosuid", "nodev"):
            if required not in tokens:
                raise GatewayPolicyError(f"tmpfs_missing_{required}")


def validate_create_payload(
    query_params: dict[str, list[str]],
    body_bytes: bytes,
    config: GatewayConfig,
) -> str:
    """Validate POST /containers/create query and JSON payload; return container name."""
    names = query_params.get("name") or []
    if len(names) != 1 or not _is_allowed_container_name(names[0], config):
        raise GatewayPolicyError("invalid_or_missing_container_name")
    container_name = names[0]

    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GatewayPolicyError("invalid_create_json") from exc

    if not isinstance(payload, dict):
        raise GatewayPolicyError("invalid_create_payload_type")

    if payload.get("Image") != config.allowed_image:
        raise GatewayPolicyError("disallowed_image")

    if payload.get("User") != config.allowed_user:
        raise GatewayPolicyError("disallowed_user")

    host_cfg = payload.get("HostConfig")
    if not isinstance(host_cfg, dict):
        raise GatewayPolicyError("missing_host_config")

    if host_cfg.get("Privileged"):
        raise GatewayPolicyError("privileged_mode_denied")

    if host_cfg.get("Binds"):
        raise GatewayPolicyError("bind_mounts_denied")

    if host_cfg.get("Mounts"):
        raise GatewayPolicyError("mounts_denied")

    if host_cfg.get("Devices"):
        raise GatewayPolicyError("devices_denied")

    if host_cfg.get("ReadonlyRootfs") is not True:
        raise GatewayPolicyError("readonly_rootfs_required")

    cap_drop_raw = host_cfg.get("CapDrop") or []
    if not isinstance(cap_drop_raw, list) or "all" not in {
        str(c).strip().lower() for c in cap_drop_raw
    }:
        raise GatewayPolicyError("cap_drop_all_required")

    if host_cfg.get("CapAdd"):
        raise GatewayPolicyError("cap_add_denied")

    sec_opts_raw = host_cfg.get("SecurityOpt") or []
    sec_opts = (
        {str(s).strip().lower() for s in sec_opts_raw}
        if isinstance(sec_opts_raw, list)
        else set()
    )
    if not ({"no-new-privileges:true", "no-new-privileges"} & sec_opts):
        raise GatewayPolicyError("no_new_privileges_required")

    if host_cfg.get("NetworkMode") != config.allowed_network:
        raise GatewayPolicyError("disallowed_network_mode")

    # Block shared host or container namespaces
    for ns_key in ("PidMode", "IpcMode", "UsernsMode", "UTSMode"):
        ns_val = host_cfg.get(ns_key)
        if ns_val:
            raise GatewayPolicyError(f"disallowed_{ns_key.lower()}")

    # Block extra NetworkingConfig attachments to non-sandbox networks
    net_cfg = payload.get("NetworkingConfig")
    if isinstance(net_cfg, dict):
        endpoints = net_cfg.get("EndpointsConfig")
        if isinstance(endpoints, dict) and endpoints:
            for net_name in endpoints:
                if net_name != config.allowed_network:
                    raise GatewayPolicyError("disallowed_endpoint_network")

    memory = host_cfg.get("Memory")
    if not isinstance(memory, int) or isinstance(memory, bool) or not (0 < memory <= config.max_memory_bytes):
        raise GatewayPolicyError("invalid_or_missing_memory_limit")

    pids = host_cfg.get("PidsLimit")
    if not isinstance(pids, int) or isinstance(pids, bool) or not (0 < pids <= config.max_pids):
        raise GatewayPolicyError("invalid_or_missing_pids_limit")

    _validate_tmpfs(host_cfg.get("Tmpfs"))

    if host_cfg.get("AutoRemove"):
        raise GatewayPolicyError("auto_remove_must_be_false")

    return container_name


def authorize_request(
    method: str,
    raw_path: str,
    body_bytes: bytes,
    config: GatewayConfig,
    tracked_ids: frozenset[str],
) -> str:
    """Authorize a single Docker API request; returns action label or raises GatewayPolicyError."""
    verb = method.upper().strip()
    path, query = normalize_docker_path(raw_path)

    # 1. Explicit high-risk denials first
    if path.startswith("/exec"):
        raise GatewayPolicyError("exec_denied")
    if path.startswith("/containers/") and re.search(r"/exec(?:/|$)", path):
        raise GatewayPolicyError("exec_denied")
    if path.startswith("/containers/") and re.search(r"/attach(?:/|$)", path):
        raise GatewayPolicyError("attach_denied")
    if path.startswith("/containers/") and re.search(r"/(?:archive|copy)(?:/|$)", path):
        raise GatewayPolicyError("archive_denied")
    if path == "/containers/json":
        raise GatewayPolicyError("container_listing_denied")
    for prefix in _DENIED_PREFIXES:
        if path == prefix or path.startswith(f"{prefix}/"):
            raise GatewayPolicyError("endpoint_denied")

    # 2. Safe metadata endpoints
    if path == "/_ping" and verb in ("GET", "HEAD"):
        return "ping"
    if path == "/version" and verb == "GET":
        return "version"

    # 3. Single allowed image inspect endpoint
    if path.startswith("/images/"):
        if verb == "GET" and path.endswith("/json"):
            img_raw = unquote(path[len("/images/") : -len("/json")])
            if img_raw == config.allowed_image:
                return "image_inspect"
        raise GatewayPolicyError("image_operation_denied")

    # 4. Hardened sandbox container creation
    if path == "/containers/create" and verb == "POST":
        validate_create_payload(query, body_bytes, config)
        return "container_create"

    # 5. Scoped lifecycle endpoints for sandbox containers ONLY
    m = re.match(r"^/containers/([^/]+)(?:/([^/]+))?$", path)
    if m:
        ref = unquote(m.group(1))
        sub = m.group(2)
        if not _is_allowed_container_ref(ref, config, tracked_ids):
            raise GatewayPolicyError("container_ref_denied")
        if sub is None and verb == "DELETE":
            return "container_delete"
        if sub == "json" and verb == "GET":
            return "container_inspect"
        if sub == "logs" and verb == "GET":
            return "container_logs"
        if sub == "start" and verb == "POST":
            return "container_start"
        if sub == "wait" and verb == "POST":
            return "container_wait"
        if sub == "stop" and verb == "POST":
            return "container_stop"
        if sub == "kill" and verb == "POST":
            return "container_kill"

    raise GatewayPolicyError("method_or_path_not_allowed")
