"""Security unit tests for the narrow SafeScope Docker API gateway policy."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_POLICY_PATH = Path(__file__).resolve().parents[2] / "sandbox" / "docker_gateway" / "policy.py"
_SPEC = importlib.util.spec_from_file_location("safescope_docker_gateway_policy", _POLICY_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

GatewayConfig = _MOD.GatewayConfig
GatewayPolicyError = _MOD.GatewayPolicyError
authorize_request = _MOD.authorize_request

CONFIG = GatewayConfig()
SCAN_NAME = "safescope-scan-a1b2c3d4e5f6"
TRACKED_ID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
TRACKED = frozenset({TRACKED_ID, TRACKED_ID[:12]})


def _valid_create_body(**overrides: object) -> bytes:
    host_cfg: dict[str, object] = {
        "Privileged": False,
        "Binds": [],
        "Mounts": [],
        "Devices": [],
        "ReadonlyRootfs": True,
        "CapDrop": ["ALL"],
        "CapAdd": [],
        "SecurityOpt": ["no-new-privileges:true"],
        "NetworkMode": "safescope_sandbox_internal",
        "Memory": 1073741824,
        "PidsLimit": 256,
        "Tmpfs": {
            "/tmp": "rw,noexec,nosuid,nodev,size=128m",
            "/dev/shm": "rw,noexec,nosuid,nodev,size=128m",
        },
        "AutoRemove": False,
    }
    if "HostConfig" in overrides and isinstance(overrides["HostConfig"], dict):
        host_cfg.update(overrides.pop("HostConfig"))  # type: ignore[arg-type]
    payload: dict[str, object] = {
        "Image": "safescope-sandbox:latest",
        "User": "10001:10001",
        "HostConfig": host_cfg,
    }
    payload.update(overrides)
    return json.dumps(payload).encode("utf-8")


@pytest.mark.parametrize(
    ("method", "path", "expected_action"),
    [
        ("GET", "/_ping", "ping"),
        ("HEAD", "/_ping", "ping"),
        ("GET", "/v1.47/_ping", "ping"),
        ("GET", "/version", "version"),
        ("GET", "/v1.47/version", "version"),
        ("GET", "/images/safescope-sandbox:latest/json", "image_inspect"),
        ("GET", "/v1.47/images/safescope-sandbox:latest/json", "image_inspect"),
        ("GET", f"/containers/{SCAN_NAME}/json", "container_inspect"),
        ("POST", f"/v1.47/containers/{SCAN_NAME}/start", "container_start"),
        ("POST", f"/containers/{SCAN_NAME}/wait", "container_wait"),
        ("GET", f"/containers/{SCAN_NAME}/logs?stdout=1&stderr=1", "container_logs"),
        ("POST", f"/containers/{SCAN_NAME}/stop", "container_stop"),
        ("POST", f"/containers/{SCAN_NAME}/kill", "container_kill"),
        ("DELETE", f"/containers/{SCAN_NAME}?force=1", "container_delete"),
        ("GET", f"/containers/{TRACKED_ID}/json", "container_inspect"),
        ("DELETE", f"/containers/{TRACKED_ID[:12]}?force=1", "container_delete"),
    ],
)
def test_gateway_allows_exact_required_operations(
    method: str, path: str, expected_action: str
) -> None:
    assert authorize_request(method, path, b"", CONFIG, TRACKED) == expected_action


def test_gateway_allows_hardened_sandbox_create() -> None:
    action = authorize_request(
        "POST",
        f"/v1.47/containers/create?name={SCAN_NAME}",
        _valid_create_body(),
        CONFIG,
        TRACKED,
    )
    assert action == "container_create"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", f"/containers/{SCAN_NAME}/exec"),
        ("POST", f"/v1.47/containers/{SCAN_NAME}/exec"),
        ("POST", "/exec/deadbeef/start"),
        ("POST", f"/containers/{SCAN_NAME}/attach"),
        ("POST", f"/containers/{SCAN_NAME}/attach/ws"),
        ("GET", f"/containers/{SCAN_NAME}/archive?path=/etc/passwd"),
        ("PUT", f"/containers/{SCAN_NAME}/archive?path=/tmp"),
        ("GET", "/containers/json"),
        ("GET", "/containers/safescope-postgres/json"),
        ("POST", "/containers/safescope-postgres/kill"),
        ("DELETE", "/containers/safescope-postgres"),
        ("GET", "/containers/deadbeefdead/json"),
        ("GET", "/images/json"),
        ("GET", "/images/postgres:16-alpine/json"),
        ("POST", "/images/create?fromImage=alpine"),
        ("DELETE", "/images/safescope-sandbox:latest"),
        ("GET", "/networks"),
        ("POST", "/networks/create"),
        ("GET", "/volumes"),
        ("GET", "/info"),
        ("GET", "/events"),
        ("POST", "/build"),
        ("GET", "/swarm"),
        ("GET", "/services"),
        ("GET", "/nodes"),
        ("GET", "/secrets"),
        ("GET", "/configs"),
        ("GET", "/plugins"),
        ("GET", "/system/df"),
        ("GET", "/v1.47/containers/../info"),
        ("GET", "/containers/%2e%2e/info"),
    ],
)
def test_gateway_denies_excessive_and_unrelated_operations(method: str, path: str) -> None:
    with pytest.raises(GatewayPolicyError):
        authorize_request(method, path, b"", CONFIG, TRACKED)


@pytest.mark.parametrize(
    ("name_query", "overrides", "expected_reason"),
    [
        ("evil-container", {}, "invalid_or_missing_container_name"),
        (SCAN_NAME, {"Image": "alpine:latest"}, "disallowed_image"),
        (SCAN_NAME, {"User": "0:0"}, "disallowed_user"),
        (SCAN_NAME, {"HostConfig": {"Privileged": True}}, "privileged_mode_denied"),
        (SCAN_NAME, {"HostConfig": {"Binds": ["/:/host"]}}, "bind_mounts_denied"),
        (
            SCAN_NAME,
            {"HostConfig": {"Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}},
            "bind_mounts_denied",
        ),
        (
            SCAN_NAME,
            {"HostConfig": {"Mounts": [{"Type": "bind", "Source": "/etc", "Target": "/etc"}]}},
            "mounts_denied",
        ),
        (
            SCAN_NAME,
            {"HostConfig": {"Devices": [{"PathOnHost": "/dev/sda"}]}},
            "devices_denied",
        ),
        (SCAN_NAME, {"HostConfig": {"ReadonlyRootfs": False}}, "readonly_rootfs_required"),
        (SCAN_NAME, {"HostConfig": {"CapDrop": []}}, "cap_drop_all_required"),
        (SCAN_NAME, {"HostConfig": {"CapAdd": ["NET_ADMIN"]}}, "cap_add_denied"),
        (SCAN_NAME, {"HostConfig": {"SecurityOpt": []}}, "no_new_privileges_required"),
        (SCAN_NAME, {"HostConfig": {"NetworkMode": "host"}}, "disallowed_network_mode"),
        (SCAN_NAME, {"HostConfig": {"NetworkMode": "backend_internal"}}, "disallowed_network_mode"),
        (SCAN_NAME, {"HostConfig": {"PidMode": "host"}}, "disallowed_pidmode"),
        (SCAN_NAME, {"HostConfig": {"Memory": 0}}, "invalid_or_missing_memory_limit"),
        (SCAN_NAME, {"HostConfig": {"Memory": 8 * 1024**3}}, "invalid_or_missing_memory_limit"),
        (SCAN_NAME, {"HostConfig": {"PidsLimit": 9999}}, "invalid_or_missing_pids_limit"),
        (
            SCAN_NAME,
            {"HostConfig": {"Tmpfs": {"/tmp": "rw,exec,nosuid,nodev"}}},
            "tmpfs_missing_noexec",
        ),
        (SCAN_NAME, {"HostConfig": {"AutoRemove": True}}, "auto_remove_must_be_false"),
    ],
)
def test_gateway_denies_insecure_container_create_payloads(
    name_query: str, overrides: dict[str, object], expected_reason: str
) -> None:
    with pytest.raises(GatewayPolicyError) as exc_info:
        authorize_request(
            "POST",
            f"/containers/create?name={name_query}",
            _valid_create_body(**overrides),
            CONFIG,
            TRACKED,
        )
    assert exc_info.value.reason == expected_reason
