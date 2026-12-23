"""Rule-based phishing, brand impersonation, and form analysis."""

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.services.url_intelligence.validator import BRAND_KEYWORDS

_KNOWN_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "accounts.google.com"),
    "amazon": ("amazon.com", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "linkedin": ("linkedin.com",),
    "github": ("github.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "stripe": ("stripe.com",),
}

_URGENCY_LURE_PHRASES = (
    "verify your account",
    "account suspended",
    "account will be closed",
    "urgent action required",
    "confirm your identity",
    "unusual activity",
    "reset your password immediately",
    "update your payment",
    "your account has been locked",
    "claim your prize",
)

_HIGH_RISK_DOWNLOAD_EXTENSIONS = (
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".scr",
    ".vbs",
    ".js",
    ".jar",
    ".apk",
    ".dmg",
    ".iso",
    ".zip",
    ".rar",
    ".7z",
)


@dataclass(slots=True)
class PhishingAnalysis:
    """Extracted phishing and brand-impersonation indicators from real evidence."""

    lookalike_brands: list[dict[str, str]] = field(default_factory=list)
    title_brand_mismatches: list[str] = field(default_factory=list)
    credential_forms: list[dict[str, object]] = field(default_factory=list)
    cross_origin_form_actions: list[str] = field(default_factory=list)
    insecure_password_forms: int = 0
    urgency_phrases_found: list[str] = field(default_factory=list)
    suspicious_downloads: list[str] = field(default_factory=list)
    external_script_domains: list[str] = field(default_factory=list)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _registrable_label(domain: str) -> str:
    return domain.lower().split(".")[0] if domain else ""


def _extract_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def analyze_phishing_indicators(
    *,
    registrable_domain: str,
    final_scheme: str,
    page_title: str | None,
    page_text: str | None,
    forms: list[dict[str, object]],
    script_sources: list[str],
    downloads: list[dict[str, object]],
) -> PhishingAnalysis:
    """Evaluate observed domain, DOM, form, script, and download metadata."""
    result = PhishingAnalysis()
    domain_lower = registrable_domain.lower()
    domain_label = _registrable_label(domain_lower)

    # 1. Domain lookalike / typosquatting detection
    for brand, legitimate_domains in _KNOWN_BRAND_DOMAINS.items():
        if domain_lower in legitimate_domains:
            continue
        if domain_label and domain_label != brand:
            dist = _levenshtein(domain_label, brand)
            if 1 <= dist <= 2 and len(brand) >= 5:
                result.lookalike_brands.append(
                    {"brand": brand, "domain": domain_lower, "edit_distance": str(dist)}
                )
            elif brand in domain_label:
                result.lookalike_brands.append(
                    {"brand": brand, "domain": domain_lower, "match": "substring"}
                )

    # 2. Brand keyword mismatch in page title
    title_lower = (page_title or "").lower()
    if title_lower:
        for brand in BRAND_KEYWORDS:
            legit = _KNOWN_BRAND_DOMAINS.get(brand, ())
            if brand in title_lower and domain_lower not in legit and brand not in domain_lower:
                result.title_brand_mismatches.append(brand)

    # 3. Form & credential collection analysis (attributes only — never values!)
    for form in forms:
        has_password = bool(form.get("has_password_input"))
        action = str(form.get("action") or "")
        action_host = _extract_host(action) if action.startswith(("http://", "https://")) else ""
        is_cross_origin = bool(
            action_host
            and domain_lower
            and action_host != domain_lower
            and not action_host.endswith(f".{domain_lower}")
        )
        if has_password:
            result.credential_forms.append(
                {
                    "method": str(form.get("method") or "get").upper(),
                    "action_host": action_host or "(same-origin)",
                    "cross_origin": is_cross_origin,
                }
            )
            if final_scheme == "http" or action.lower().startswith("http://"):
                result.insecure_password_forms += 1
        if is_cross_origin and has_password:
            result.cross_origin_form_actions.append(action_host)

    # 4. Urgency / social engineering text cues
    combined_text = f"{title_lower}\n{(page_text or '').lower()}"
    for phrase in _URGENCY_LURE_PHRASES:
        if phrase in combined_text:
            result.urgency_phrases_found.append(phrase)

    # 5. External script origins
    ext_script_domains: set[str] = set()
    for src in script_sources:
        host = _extract_host(src)
        if host and domain_lower and host != domain_lower and not host.endswith(f".{domain_lower}"):
            ext_script_domains.add(host)
    result.external_script_domains = sorted(ext_script_domains)[:25]

    # 6. Risky download extensions
    for item in downloads:
        filename = str(item.get("filename") or "").lower()
        if any(filename.endswith(ext) for ext in _HIGH_RISK_DOWNLOAD_EXTENSIONS):
            result.suspicious_downloads.append(str(item.get("filename") or "unknown"))

    return result
