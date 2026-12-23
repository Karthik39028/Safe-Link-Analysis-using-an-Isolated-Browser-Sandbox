"""Security tests for SafeScope egress proxy SSRF, DNS-rebinding, and isolation policy."""

import importlib.util
import sys
from pathlib import Path

import pytest

_POLICY_PATH = Path(__file__).resolve().parents[2] / "sandbox" / "network" / "policy.py"
_SPEC = importlib.util.spec_from_file_location("safescope_egress_network_policy", _POLICY_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

EgressBlockedError = _MOD.EgressBlockedError
resolve_and_pin_target = _MOD.resolve_and_pin_target


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("127.0.0.1", 80),
        ("127.0.0.2", 443),
        ("127.1", 80),
        ("0177.0.0.1", 80),
        ("0x7f000001", 80),
        ("2130706433", 80),
        ("localhost", 80),
        ("sub.localhost", 80),
        ("10.0.0.1", 80),
        ("172.16.0.1", 443),
        ("192.168.1.10", 80),
        ("100.64.0.1", 80),
        ("169.254.169.254", 80),
        ("metadata.google.internal", 80),
        ("metadata.goog", 80),
        ("::1", 80),
        ("::ffff:127.0.0.1", 80),
        ("::ffff:169.254.169.254", 80),
        ("fc00::1", 80),
        ("fe80::1", 80),
        ("fd00:ec2::254", 80),
        ("postgres", 5432),
        ("redis", 6379),
        ("backend", 8000),
        ("host.docker.internal", 80),
        ("example.com", 22),
        ("example.com", 6379),
    ],
)
def test_egress_policy_blocks_restricted_targets(host: str, port: int) -> None:
    with pytest.raises(EgressBlockedError):
        resolve_and_pin_target(host, port)


def test_egress_policy_pins_public_ip_and_blocks_rebinding() -> None:
    calls = 0

    def public_then_loopback(_: str, __: int) -> list[str]:
        nonlocal calls
        calls += 1
        return ["93.184.216.34"] if calls == 1 else ["127.0.0.1"]

    # First resolution succeeds once and returns pinned numeric IP
    pinned = resolve_and_pin_target("public.example.com", 443, resolver=public_then_loopback)
    assert pinned == "93.184.216.34"
    assert calls == 1

    # Second resolution (redirect hop / new request) detects loopback and blocks!
    with pytest.raises(EgressBlockedError, match="resolved_loopback"):
        resolve_and_pin_target("public.example.com", 443, resolver=public_then_loopback)


def test_egress_policy_blocks_mixed_dns_answers() -> None:
    def mixed(_: str, __: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.5"]

    with pytest.raises(EgressBlockedError):
        resolve_and_pin_target("dual.example.com", 80, resolver=mixed)
