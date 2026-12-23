"""DNS (A, AAAA, CNAME) and IP-pinned TLS certificate inspection."""

import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

import dns.exception
import dns.resolver

from app.models.scan import EvidenceCollectionStatus


@dataclass(slots=True)
class DnsResult:
    """Structured DNS record lookup outcome with explicit collection status."""

    status: EvidenceCollectionStatus
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    error_reason: str | None = None

    def to_payload(self) -> dict[str, object]:
        return {
            "a_records": self.a_records,
            "aaaa_records": self.aaaa_records,
            "cname_records": self.cname_records,
        }


@dataclass(slots=True)
class TlsResult:
    """Structured TLS certificate inspection outcome pinned to a validated IP."""

    status: EvidenceCollectionStatus
    protocol_version: str | None = None
    subject: dict[str, str] = field(default_factory=dict)
    issuer: dict[str, str] = field(default_factory=dict)
    san_dns_names: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    is_expired: bool | None = None
    is_self_signed: bool | None = None
    hostname_verified: bool | None = None
    error_reason: str | None = None

    def to_payload(self) -> dict[str, object]:
        return {
            "protocol_version": self.protocol_version,
            "subject": self.subject,
            "issuer": self.issuer,
            "san_dns_names": self.san_dns_names,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_expired": self.is_expired,
            "is_self_signed": self.is_self_signed,
            "hostname_verified": self.hostname_verified,
        }


def inspect_dns(hostname: str, *, timeout_seconds: float = 3.0) -> DnsResult:
    """Resolve A, AAAA, and CNAME records with strict timeouts."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds

    a_records: list[str] = []
    aaaa_records: list[str] = []
    cname_records: list[str] = []
    errors: list[str] = []

    for rtype, target_list in (
        ("A", a_records),
        ("AAAA", aaaa_records),
        ("CNAME", cname_records),
    ):
        try:
            answers = resolver.resolve(hostname, rtype, lifetime=timeout_seconds)
            for answer in answers:
                value = str(answer).rstrip(".")
                if value not in target_list:
                    target_list.append(value)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.Timeout:
            errors.append(f"{rtype}_timeout")
        except dns.exception.DNSException as exc:
            errors.append(f"{rtype}_{type(exc).__name__}")

    if a_records or aaaa_records or cname_records:
        return DnsResult(
            status=EvidenceCollectionStatus.COLLECTED,
            a_records=a_records,
            aaaa_records=aaaa_records,
            cname_records=cname_records,
            error_reason="; ".join(errors) if errors else None,
        )
    if errors:
        return DnsResult(
            status=EvidenceCollectionStatus.UNAVAILABLE,
            error_reason="; ".join(errors),
        )
    return DnsResult(
        status=EvidenceCollectionStatus.FAILED,
        error_reason="No A, AAAA, or CNAME records found.",
    )


def _flatten_dn(dn_tuples: tuple[tuple[tuple[str, str], ...], ...] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if not dn_tuples:
        return result
    for rdn in dn_tuples:
        for key, value in rdn:
            result[key] = value
    return result


def inspect_tls(
    hostname: str,
    port: int,
    validated_ip: str,
    scheme: str,
    *,
    timeout_seconds: float = 3.0,
) -> TlsResult:
    """Connect directly to a pre-validated IP (SNI=hostname) and inspect TLS metadata."""
    if scheme != "https":
        return TlsResult(
            status=EvidenceCollectionStatus.NOT_APPLICABLE,
            error_reason="Plain HTTP target does not use TLS.",
        )

    context = ssl.create_default_context()
    hostname_verified = True
    try:
        with socket.create_connection(
            (validated_ip, port), timeout=timeout_seconds
        ) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                protocol = tls_sock.version()
    except ssl.SSLCertVerificationError as exc:
        # Record verification failure honestly without claiming safety.
        return TlsResult(
            status=EvidenceCollectionStatus.COLLECTED,
            hostname_verified=False,
            error_reason=f"TLS verification failed: {exc.verify_message}",
        )
    except (TimeoutError, socket.timeout):
        return TlsResult(
            status=EvidenceCollectionStatus.UNAVAILABLE,
            error_reason="TLS handshake timed out.",
        )
    except OSError as exc:
        return TlsResult(
            status=EvidenceCollectionStatus.FAILED,
            error_reason=f"TLS connection error ({type(exc).__name__}).",
        )

    if not cert:
        return TlsResult(
            status=EvidenceCollectionStatus.UNAVAILABLE,
            protocol_version=protocol,
            error_reason="Peer did not provide certificate details.",
        )

    subject = _flatten_dn(cert.get("subject"))  # type: ignore[arg-type]
    issuer = _flatten_dn(cert.get("issuer"))  # type: ignore[arg-type]
    san_entries = cert.get("subjectAltName", ())
    san_dns = [value for kind, value in san_entries if kind == "DNS"]

    not_before_str = cert.get("notBefore")
    not_after_str = cert.get("notAfter")
    is_expired: bool | None = None
    if isinstance(not_after_str, str):
        try:
            expiry = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            is_expired = expiry < datetime.now(timezone.utc)
        except ValueError:
            is_expired = None

    is_self_signed = bool(subject) and subject == issuer
    return TlsResult(
        status=EvidenceCollectionStatus.COLLECTED,
        protocol_version=protocol,
        subject=subject,
        issuer=issuer,
        san_dns_names=san_dns[:20],
        not_before=not_before_str if isinstance(not_before_str, str) else None,
        not_after=not_after_str if isinstance(not_after_str, str) else None,
        is_expired=is_expired,
        is_self_signed=is_self_signed,
        hostname_verified=hostname_verified,
    )
