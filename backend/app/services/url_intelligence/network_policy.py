"""SSRF network policy blocking loopback, private, link-local, metadata, and alternative IPs."""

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


class BlockedTargetError(ValueError):
    """Raised when a URL host or resolved IP violates SafeScope SSRF egress policy."""

    def __init__(self, reason: str, target: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.target = target


def _parse_single_ipv4_part(part: str) -> int | None:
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
    """Parse canonical or obfuscated IP representations (int, hex, octal, short dotted)."""
    cleaned = hostname.strip().strip("[]").rstrip(".")
    if not cleaned:
        return None

    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Single integer or hex IPv4 (e.g., 2130706433, 0x7f000001)
    if _INTEGER_OR_HEX_IP_RE.match(cleaned):
        try:
            value = int(cleaned, 16) if cleaned.lower().startswith("0x") else int(cleaned, 10)
            if 0 <= value <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(value)
        except ValueError:
            return None

    # Shorthand / octal / hex dotted IPv4 (e.g., 127.1, 0177.0.0.1, 0x7f.0.0.1)
    parts = cleaned.split(".")
    if 2 <= len(parts) <= 4:
        parsed_parts = [_parse_single_ipv4_part(part) for part in parts]
        if all(part is not None for part in parsed_parts):
            nums = [part for part in parsed_parts if part is not None]
            if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if (
                len(nums) == 3
                and 0 <= nums[0] <= 255
                and 0 <= nums[1] <= 255
                and 0 <= nums[2] <= 0xFFFF
            ):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
            if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                return ipaddress.IPv4Address(
                    (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
                )
    return None


def classify_blocked_ip(ip_obj: IPAddress) -> str | None:
    """Return a block reason string if the IP is disallowed, otherwise None."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            mapped_reason = classify_blocked_ip(ip_obj.ipv4_mapped)
            if mapped_reason is not None:
                return f"ipv4_mapped_{mapped_reason}"
        if ip_obj.sixtofour is not None:
            sixtofour_reason = classify_blocked_ip(ip_obj.sixtofour)
            if sixtofour_reason is not None:
                return f"sixtofour_{sixtofour_reason}"
        if ip_obj.teredo is not None:
            return "teredo_address_blocked"

    if ip_obj == ipaddress.ip_address("169.254.169.254") or ip_obj == ipaddress.ip_address(
        "fd00:ec2::254"
    ):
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
    for network in _BLOCKED_NETWORKS:
        if ip_obj in network:
            return f"blocked_network_{network}"
    return None


def _is_test_target_allowed(hostname: str, port: int, allow_test_target: str) -> bool:
    if not allow_test_target:
        return False
    allowed = allow_test_target.strip().lower()
    if not allowed:
        return False
    candidates = [item.strip() for item in allowed.split(",") if item.strip()]
    normalized_host = hostname.strip().lower().rstrip(".")
    target_with_port = f"{normalized_host}:{port}"
    return target_with_port in candidates or normalized_host in candidates


def validate_hostname_policy(
    hostname: str,
    port: int,
    *,
    allow_test_target: str = "",
) -> None:
    """Reject internal/metadata hostnames and literal blocked IPs prior to DNS lookup."""
    normalized = hostname.strip().lower().strip("[]").rstrip(".")
    if not normalized:
        raise BlockedTargetError("Empty hostname is not allowed.", hostname)

    if _is_test_target_allowed(normalized, port, allow_test_target):
        return

    if normalized in BLOCKED_METADATA_HOSTS:
        raise BlockedTargetError("Cloud metadata hostname is blocked.", normalized)
    if normalized in BLOCKED_INTERNAL_HOSTNAMES or normalized.endswith(".localhost"):
        raise BlockedTargetError("Local/internal hostname is blocked.", normalized)
    if normalized.endswith(".internal") or normalized.endswith(".local"):
        raise BlockedTargetError("Internal DNS suffix is blocked.", normalized)

    alt_ip = parse_alternative_ip(normalized)
    if alt_ip is not None:
        reason = classify_blocked_ip(alt_ip)
        if reason is not None:
            raise BlockedTargetError(f"Blocked IP target ({reason}).", normalized)
        return

    # Reject single-label hostnames (e.g., "postgres", "redis", "metadata")
    if "." not in normalized:
        raise BlockedTargetError("Single-label internal hostname is blocked.", normalized)


def _default_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    resolver: ResolverFn | None = None,
    allow_test_target: str = "",
) -> list[str]:
    """Validate hostname, resolve DNS once, and verify ALL returned IPs are public."""
    normalized = hostname.strip().lower().strip("[]").rstrip(".")
    validate_hostname_policy(normalized, port, allow_test_target=allow_test_target)

    if _is_test_target_allowed(normalized, port, allow_test_target):
        alt_ip = parse_alternative_ip(normalized)
        if alt_ip is not None:
            return [str(alt_ip)]
        resolve_fn = resolver or _default_resolver
        try:
            return resolve_fn(normalized, port)
        except OSError as exc:
            raise ValueError(f"DNS resolution failed for {normalized}") from exc

    alt_ip = parse_alternative_ip(normalized)
    if alt_ip is not None:
        reason = classify_blocked_ip(alt_ip)
        if reason is not None:
            raise BlockedTargetError(f"Blocked IP target ({reason}).", normalized)
        return [str(alt_ip)]

    resolve_fn = resolver or _default_resolver
    try:
        resolved_ips = resolve_fn(normalized, port)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {normalized}") from exc

    if not resolved_ips:
        raise ValueError(f"DNS resolution returned no addresses for {normalized}")

    validated: list[str] = []
    for ip_str in resolved_ips:
        parsed_ip = ipaddress.ip_address(ip_str)
        reason = classify_blocked_ip(parsed_ip)
        if reason is not None:
            raise BlockedTargetError(
                f"Hostname resolved to blocked address ({reason}).", normalized
            )
        validated.append(str(parsed_ip))
    return validated
