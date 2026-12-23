"""URL validation, canonical normalization, and suspicious lexical pattern detection."""

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from app.services.url_intelligence.network_policy import parse_alternative_ip

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = frozenset({"http", "https"})

SUSPICIOUS_TLDS = frozenset(
    {
        "zip",
        "mov",
        "xyz",
        "top",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "click",
        "link",
        "work",
        "support",
        "loan",
        "rest",
        "buzz",
        "monster",
    }
)

BRAND_KEYWORDS = (
    "paypal",
    "microsoft",
    "apple",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "linkedin",
    "github",
    "dropbox",
    "docusign",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "coinbase",
    "binance",
    "stripe",
)

PHISHING_PATH_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "wallet",
    "billing",
    "password",
    "reset",
    "auth",
    "webscr",
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTI_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TWO_PART_PUBLIC_SUFFIXES = frozenset(
    {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "com.au", "net.au", "co.jp"}
)


class InvalidUrlError(ValueError):
    """Raised when a submitted URL fails syntax or scheme validation."""


@dataclass(slots=True)
class UrlAnalysis:
    """Normalized URL metadata and static suspicious lexical indicators."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    ascii_hostname: str
    port: int
    path: str
    registrable_domain: str
    tld: str
    is_ip_literal: bool
    is_obfuscated_ip: bool
    is_punycode: bool
    has_mixed_script_homograph: bool
    has_userinfo: bool
    subdomain_depth: int
    suspicious_patterns: list[str] = field(default_factory=list)
    brand_subdomain_hits: list[str] = field(default_factory=list)

    def to_evidence_payload(self) -> dict[str, object]:
        return {
            "original_url": self.original_url,
            "normalized_url": self.normalized_url,
            "scheme": self.scheme,
            "hostname": self.hostname,
            "ascii_hostname": self.ascii_hostname,
            "port": self.port,
            "registrable_domain": self.registrable_domain,
            "tld": self.tld,
            "is_ip_literal": self.is_ip_literal,
            "is_obfuscated_ip": self.is_obfuscated_ip,
            "is_punycode": self.is_punycode,
            "has_mixed_script_homograph": self.has_mixed_script_homograph,
            "has_userinfo": self.has_userinfo,
            "subdomain_depth": self.subdomain_depth,
            "suspicious_patterns": self.suspicious_patterns,
            "brand_subdomain_hits": self.brand_subdomain_hits,
        }


def _extract_registrable_domain(hostname: str) -> tuple[str, str, int]:
    cleaned = hostname.strip().lower().strip("[]").rstrip(".")
    if parse_alternative_ip(cleaned) is not None:
        return cleaned, "", 0
    labels = [label for label in cleaned.split(".") if label]
    if len(labels) <= 1:
        return cleaned, "", 0
    tld = labels[-1]
    suffix2 = ".".join(labels[-2:])
    if len(labels) >= 3 and suffix2 in _TWO_PART_PUBLIC_SUFFIXES:
        reg = ".".join(labels[-3:])
        depth = max(0, len(labels) - 3)
        return reg, suffix2, depth
    reg = ".".join(labels[-2:])
    depth = max(0, len(labels) - 2)
    return reg, tld, depth


def _has_mixed_scripts(hostname: str) -> bool:
    scripts: set[str] = set()
    for ch in hostname:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"):
            if script in name:
                scripts.add(script)
                break
    return len(scripts) > 1


def validate_and_normalize_url(raw_url: str) -> UrlAnalysis:
    """Validate syntax, allow only HTTP(S), normalize, and detect static indicators."""
    if not isinstance(raw_url, str):
        raise InvalidUrlError("URL must be a string.")

    stripped = raw_url.strip()
    if not stripped:
        raise InvalidUrlError("URL must not be empty.")
    if len(stripped) > MAX_URL_LENGTH:
        raise InvalidUrlError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
    if _CONTROL_CHAR_RE.search(stripped):
        raise InvalidUrlError("URL must not contain control characters.")
    if any(ch.isspace() for ch in stripped):
        raise InvalidUrlError("URL must not contain whitespace.")

    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidUrlError(
            "Only http:// and https:// URLs are allowed."
        )
    if not parsed.netloc or not parsed.hostname:
        raise InvalidUrlError("URL must include a valid hostname.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise InvalidUrlError("URL contains an invalid port.") from exc

    default_port = 443 if scheme == "https" else 80
    port = explicit_port if explicit_port is not None else default_port

    raw_hostname = parsed.hostname.lower().rstrip(".")
    has_userinfo = "@" in parsed.netloc

    try:
        ascii_hostname = raw_hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidUrlError("URL hostname contains invalid IDN characters.") from exc

    alt_ip = parse_alternative_ip(ascii_hostname)
    is_ip_literal = alt_ip is not None
    is_obfuscated_ip = False
    if alt_ip is not None and ascii_hostname.strip("[]") != str(alt_ip):
        is_obfuscated_ip = True

    is_punycode = "xn--" in ascii_hostname
    unicode_host = raw_hostname
    if is_punycode:
        try:
            unicode_host = ascii_hostname.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_host = raw_hostname
    has_mixed_script = _has_mixed_scripts(unicode_host)

    registrable_domain, tld, subdomain_depth = _extract_registrable_domain(ascii_hostname)
    path = parsed.path or "/"

    # Build canonical netloc without leaking userinfo into logs/normalization display
    host_display = f"[{ascii_hostname}]" if ":" in ascii_hostname else ascii_hostname
    netloc = host_display if port == default_port else f"{host_display}:{port}"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))

    # Static suspicious pattern detection
    patterns: list[str] = []
    if has_userinfo:
        patterns.append("userinfo_at_authority")
    if is_ip_literal:
        patterns.append("ip_based_url")
    if is_obfuscated_ip:
        patterns.append("obfuscated_ip_encoding")
    if is_punycode:
        patterns.append("punycode_idn_hostname")
    if has_mixed_script:
        patterns.append("mixed_script_homograph")
    if len(stripped) >= 120:
        patterns.append("excessive_url_length")
    if subdomain_depth >= 3:
        patterns.append("excessive_subdomain_depth")
    if tld in SUSPICIOUS_TLDS:
        patterns.append("high_risk_tld")
    if port not in (80, 443):
        patterns.append("non_standard_port")
    if len(_MULTI_PCT_RE.findall(stripped)) >= 5:
        patterns.append("heavy_percent_encoding")
    if scheme == "http":
        patterns.append("insecure_http_transport")
    if "//" in path.lstrip("/"):
        patterns.append("double_slash_in_path")
    if ascii_hostname.count("-") >= 4:
        patterns.append("excessive_hyphens_in_host")

    lower_path_query = f"{path}?{parsed.query}".lower()
    if any(kw in lower_path_query for kw in PHISHING_PATH_KEYWORDS):
        patterns.append("sensitive_path_keywords")

    subdomain_prefix = (
        ascii_hostname[: -(len(registrable_domain) + 1)]
        if ascii_hostname.endswith(f".{registrable_domain}")
        else ""
    )
    brand_subdomain_hits = [
        brand
        for brand in BRAND_KEYWORDS
        if brand in subdomain_prefix and brand not in registrable_domain
    ]
    if brand_subdomain_hits:
        patterns.append("brand_keyword_in_subdomain")

    return UrlAnalysis(
        original_url=stripped,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=raw_hostname,
        ascii_hostname=ascii_hostname,
        port=port,
        path=path,
        registrable_domain=registrable_domain,
        tld=tld,
        is_ip_literal=is_ip_literal,
        is_obfuscated_ip=is_obfuscated_ip,
        is_punycode=is_punycode,
        has_mixed_script_homograph=has_mixed_script,
        has_userinfo=has_userinfo,
        subdomain_depth=subdomain_depth,
        suspicious_patterns=patterns,
        brand_subdomain_hits=brand_subdomain_hits,
    )
