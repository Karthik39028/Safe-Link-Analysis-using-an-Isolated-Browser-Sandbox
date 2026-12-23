"""Unit tests for URL validation, SSRF policy, phishing analysis, and risk scoring."""

import pytest

from app.models.scan import EvidenceCollectionStatus, RiskClassification
from app.services.phishing.analyzer import analyze_phishing_indicators
from app.services.risk_engine.engine import evaluate_risk
from app.services.threat_intel.provider import ThreatIntelResult, check_threat_intelligence
from app.services.url_intelligence.dns_tls import DnsResult, TlsResult
from app.services.url_intelligence.network_policy import (
    BlockedTargetError,
    resolve_and_validate_host,
)
from app.services.url_intelligence.validator import (
    InvalidUrlError,
    validate_and_normalize_url,
)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "gopher://127.0.0.1:6379/_INFO",
        "https://example.com/has space",
        "https://" + "a" * 2050 + ".com",
    ],
)
def test_invalid_or_disallowed_urls_rejected(bad_url: str) -> None:
    with pytest.raises(InvalidUrlError):
        validate_and_normalize_url(bad_url)


def test_url_normalization_and_pattern_detection() -> None:
    analysis = validate_and_normalize_url(
        "http://user:pass@paypal.secure-login.example.xyz:8080/login/verify?a=1#frag"
    )
    assert analysis.scheme == "http"
    assert analysis.port == 8080
    assert analysis.registrable_domain == "example.xyz"
    assert "user:pass" not in analysis.normalized_url
    assert "userinfo_at_authority" in analysis.suspicious_patterns
    assert "brand_keyword_in_subdomain" in analysis.suspicious_patterns
    assert "high_risk_tld" in analysis.suspicious_patterns
    assert "non_standard_port" in analysis.suspicious_patterns
    assert "insecure_http_transport" in analysis.suspicious_patterns
    assert "sensitive_path_keywords" in analysis.suspicious_patterns


def test_obfuscated_ip_detected_and_blocked() -> None:
    analysis = validate_and_normalize_url("http://2130706433/admin")
    assert analysis.is_ip_literal is True
    assert analysis.is_obfuscated_ip is True
    assert "obfuscated_ip_encoding" in analysis.suspicious_patterns

    for target in (
        "127.0.0.1",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "10.0.0.5",
        "172.16.0.10",
        "192.168.1.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "fd00:ec2::254",
        "localhost",
        "metadata.google.internal",
        "postgres",
        "redis",
    ):
        with pytest.raises(BlockedTargetError):
            resolve_and_validate_host(target, 80)


def test_dns_rebinding_rejected_when_any_ip_is_private() -> None:
    def mixed_resolver(_: str, __: int) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"]

    with pytest.raises(BlockedTargetError, match="cloud_metadata_endpoint|link_local"):
        resolve_and_validate_host("rebind.example.com", 443, resolver=mixed_resolver)


def test_phishing_and_risk_scoring_critical() -> None:
    url_analysis = validate_and_normalize_url("http://paypa1-verify.example.xyz/login")
    phishing = analyze_phishing_indicators(
        registrable_domain="paypa1.example",
        final_scheme="http",
        page_title="PayPal Account Verification",
        page_text="Urgent action required! Your account will be closed. Verify your account now.",
        forms=[
            {
                "action": "http://steal.attacker.example/collect",
                "method": "post",
                "has_password_input": True,
            }
        ],
        script_sources=["http://cdn.evil.example/hook.js"],
        downloads=[{"filename": "security_update.exe"}],
    )
    assessment = evaluate_risk(
        url_analysis=url_analysis,
        dns_result=DnsResult(status=EvidenceCollectionStatus.COLLECTED, a_records=["93.184.216.34"]),
        tls_result=TlsResult(status=EvidenceCollectionStatus.NOT_APPLICABLE),
        sandbox_status=EvidenceCollectionStatus.COLLECTED,
        redirect_count=4,
        blocked_egress_count=0,
        external_domain_count=10,
        browser_error_count=2,
        download_count=1,
        phishing=phishing,
        threat_intel=ThreatIntelResult(
            status=EvidenceCollectionStatus.UNAVAILABLE,
            provider="local_blocklist",
        ),
    )
    assert assessment.risk_score >= 70
    assert assessment.risk_classification == RiskClassification.CRITICAL
    assert "threat_intelligence" in assessment.missing_checks
    assert any(f.name == "Cross-Origin Credential Form Submission" for f in assessment.findings)


def test_missing_evidence_is_inconclusive_never_low_risk() -> None:
    url_analysis = validate_and_normalize_url("https://example.com/")
    assessment = evaluate_risk(
        url_analysis=url_analysis,
        dns_result=None,
        tls_result=None,
        sandbox_status=EvidenceCollectionStatus.FAILED,
        redirect_count=0,
        blocked_egress_count=0,
        external_domain_count=0,
        browser_error_count=0,
        download_count=0,
        phishing=None,
        threat_intel=check_threat_intelligence("example.com"),
    )
    assert assessment.risk_score == 0
    assert assessment.evidence_coverage < 0.5
    assert assessment.risk_classification == RiskClassification.INCONCLUSIVE
    assert "sandbox_inspection" in assessment.missing_checks
    assert "threat_intelligence" in assessment.missing_checks


def test_low_risk_requires_sufficient_evidence_coverage() -> None:
    url_analysis = validate_and_normalize_url("https://example.com/")
    assessment = evaluate_risk(
        url_analysis=url_analysis,
        dns_result=DnsResult(status=EvidenceCollectionStatus.COLLECTED, a_records=["93.184.216.34"]),
        tls_result=TlsResult(
            status=EvidenceCollectionStatus.COLLECTED,
            hostname_verified=True,
            is_expired=False,
            is_self_signed=False,
        ),
        sandbox_status=EvidenceCollectionStatus.COLLECTED,
        redirect_count=0,
        blocked_egress_count=0,
        external_domain_count=0,
        browser_error_count=0,
        download_count=0,
        phishing=analyze_phishing_indicators(
            registrable_domain="example.com",
            final_scheme="https",
            page_title="Example Domain",
            page_text="This domain is for use in illustrative examples.",
            forms=[],
            script_sources=[],
            downloads=[],
        ),
        threat_intel=ThreatIntelResult(
            status=EvidenceCollectionStatus.UNAVAILABLE,
            provider="local_blocklist",
        ),
    )
    assert assessment.risk_score == 0
    assert assessment.evidence_coverage == 0.8
    assert assessment.risk_classification == RiskClassification.LOW
