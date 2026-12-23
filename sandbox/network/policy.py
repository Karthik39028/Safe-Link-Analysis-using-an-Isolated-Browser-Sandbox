"""Standalone SSRF egress policy for the SafeScope isolated browser sandbox proxy.

Zero third-party dependencies so the egress proxy container stays minimal.
"""

import ipaddress
import re
import socket
from collections.abc import Callable

BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.aws.internal",
        "metadata.azure.com",
        "instance-data",
    }
)

BLOCKED_INTERNAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "host.docker.internal",
        "gateway.docker.internal",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

_INTEGER_OR_HEX_IP_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|[0-9]+)$")
_DOTTED_PART_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[[str, int], list[str]]


class EgressBlockedError(Exception):
    """Raised when an outbound connection violates SSRF/egress policy."""

    def __init__(self, reason: str, host: str, port: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.host = host
        self.port = port


def _parse_part(part: str) -> int | None:
    if not _DOTTED_PART_RE.match(part):
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8)
        return int(part, 10)
    except ValueError:
        return None


def parse_alternative_ip(hostname: str) -> IPAddress | None:
    cleaned = hostname.strip().strip("[]").rstrip(".")
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    if _INTEGER_OR_HEX_IP_RE.match(cleaned):
        try:
            val = int(cleaned, 16) if cleaned.lower().startswith("0x") else int(cleaned, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    parts = cleaned.split(".")
    if 2 <= len(parts) <= 4:
        parsed = [_parse_part(p) for p in parts]
        if all(p is not None for p in parsed):
            nums = [p for p in parsed if p is not None]
            if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
            if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
    return None


def classify_blocked_ip(ip_obj: IPAddress) -> str | None:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            mapped = classify_blocked_ip(ip_obj.ipv4_mapped)
            if mapped is not None:
                return f"ipv4_mapped_{mapped}"
        if ip_obj.sixtofour is not None:
            sixtofour = classify_blocked_ip(ip_obj.sixtofour)
            if sixtofour is not None:
                return f"sixtofour_{sixtofour}"
        if ip_obj.teredo is not None:
            return "teredo_address_blocked"
    if ip_obj == ipaddress.ip_address("169.254.169.254") or ip_obj == ipaddress.ip_address("fd00:ec2::254"):
        return "cloud_metadata_endpoint"
    if ip_obj.is_loopback:
        return "loopback_address"
    if ip_obj.is_link_local:
        return "link_local_address"
    if ip_obj.is_multicast:
        return "multicast_address"
    if ip_obj.is_unspecified:
        return "unspecified_address"
    if ip_obj.is_reserved:
        return "reserved_address"
    if ip_obj.is_private:
        return "private_address"
    for net in _BLOCKED_NETWORKS:
        if ip_obj in net:
            return f"blocked_network_{net}"
    return None


def _is_test_target_allowed(host: str, port: int, allow_test_target: str) -> bool:
    if not allow_test_target:
        return False
    allowed = [item.strip().lower() for item in allow_test_target.split(",") if item.strip()]
    normalized = host.strip().lower().strip("[]").rstrip(".")
    return f"{normalized}:{port}" in allowed or normalized in allowed


def _default_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def resolve_and_pin_target(
    host: str,
    port: int,
    *,
    allowed_ports: frozenset[int] = frozenset({80, 443}),
    allow_test_target: str = "",
    resolver: ResolverFn | None = None,
) -> str:
    """Validate host/port, resolve DNS ONCE, check ALL returned IPs, and return pinned IP."""
    normalized = host.strip().lower().strip("[]").rstrip(".")
    if not normalized:
        raise EgressBlockedError("empty_hostname", host, port)

    is_test_allowed = _is_test_target_allowed(normalized, port, allow_test_target)
    if not is_test_allowed and port not in allowed_ports:
        raise EgressBlockedError(f"disallowed_port_{port}", normalized, port)

    if is_test_allowed:
        alt = parse_alternative_ip(normalized)
        if alt is not None:
            return str(alt)
        resolve_fn = resolver or _default_resolver
        try:
            resolved = resolve_fn(normalized, port)
        except OSError as exc:
            raise EgressBlockedError("dns_resolution_failed", normalized, port) from exc
        if not resolved:
            raise EgressBlockedError("dns_no_records", normalized, port)
        return str(ipaddress.ip_address(resolved[0]))

    if normalized in BLOCKED_METADATA_HOSTS:
        raise EgressBlockedError("cloud_metadata_hostname", normalized, port)
    if normalized in BLOCKED_INTERNAL_HOSTNAMES or normalized.endswith(".localhost"):
        raise EgressBlockedError("local_hostname_blocked", normalized, port)
    if normalized.endswith(".internal") or normalized.endswith(".local"):
        raise EgressBlockedError("internal_dns_suffix_blocked", normalized, port)

    alt = parse_alternative_ip(normalized)
    if alt is not None:
        reason = classify_blocked_ip(alt)
        if reason is not None:
            raise EgressBlockedError(reason, normalized, port)
        return str(alt)

    if "." not in normalized:
        raise EgressBlockedError("single_label_internal_hostname", normalized, port)

    resolve_fn = resolver or _default_resolver
    try:
        resolved_ips = resolve_fn(normalized, port)
    except OSError as exc:
        raise EgressBlockedError("dns_resolution_failed", normalized, port) from exc

    if not resolved_ips:
        raise EgressBlockedError("dns_no_records", normalized, port)

    validated: list[str] = []
    for ip_str in resolved_ips:
        parsed_ip = ipaddress.ip_address(ip_str)
        reason = classify_blocked_ip(parsed_ip)
        if reason is not None:
            raise EgressBlockedError(f"resolved_{reason}", normalized, port)
        validated.append(str(parsed_ip))

    # Pin connection to the FIRST validated numeric IP to prevent DNS rebinding TOCTOU.
    return validated[0]
