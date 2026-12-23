"""Deterministic, explainable risk scoring engine.

Risk categories:
  0–19:   low (ONLY when evidence_coverage >= 0.5; otherwise inconclusive)
  20–39:  moderate
  40–69:  high
  70–100: critical

Missing evidence is never interpreted as proof of safety.
"""

from dataclasses import dataclass, field

from app.models.scan import (
    EvidenceCollectionStatus,
    FindingConfidence,
    FindingSeverity,
    RiskClassification,
)
from app.services.phishing.analyzer import PhishingAnalysis
from app.services.threat_intel.provider import ThreatIntelResult
from app.services.url_intelligence.dns_tls import DnsResult, TlsResult
from app.services.url_intelligence.validator import UrlAnalysis


@dataclass(slots=True)
class FindingResult:
    """Single explainable security finding produced by the risk engine."""

    name: str
    category: str
    severity: FindingSeverity
    confidence: FindingConfidence
    score_impact: int
    explanation: str
    supporting_evidence: dict[str, object] | list[object]
    recommended_action: str


@dataclass(slots=True)
class RiskAssessment:
    """Complete risk evaluation with explicit evidence coverage disclosure."""

    risk_score: int
    risk_classification: RiskClassification
    evidence_coverage: float
    findings: list[FindingResult] = field(default_factory=list)
    missing_checks: list[str] = field(default_factory=list)
    summary_text: str = ""

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "summary": self.summary_text,
            "evidence_coverage": self.evidence_coverage,
            "finding_count": len(self.findings),
            "missing_checks": self.missing_checks,
            "note": (
                "A low score reflects only collected indicators and does not guarantee safety."
                if self.risk_classification == RiskClassification.LOW
                else (
                    "Insufficient evidence was collected to classify this URL as low risk."
                    if self.risk_classification == RiskClassification.INCONCLUSIVE
                    else "Score is derived transparently from the listed rule-based findings."
                )
            ),
        }


def classify_score(score: int, evidence_coverage: float) -> RiskClassification:
    """Map numeric score and evidence coverage to a risk category."""
    clamped = max(0, min(100, score))
    if clamped >= 70:
        return RiskClassification.CRITICAL
    if clamped >= 40:
        return RiskClassification.HIGH
    if clamped >= 20:
        return RiskClassification.MODERATE
    if evidence_coverage < 0.5:
        return RiskClassification.INCONCLUSIVE
    return RiskClassification.LOW


def evaluate_risk(
    *,
    url_analysis: UrlAnalysis | None,
    dns_result: DnsResult | None,
    tls_result: TlsResult | None,
    sandbox_status: EvidenceCollectionStatus,
    redirect_count: int,
    blocked_egress_count: int,
    external_domain_count: int,
    browser_error_count: int,
    download_count: int,
    phishing: PhishingAnalysis | None,
    threat_intel: ThreatIntelResult | None,
    ssrf_block_reason: str | None = None,
) -> RiskAssessment:
    """Evaluate all collected evidence and emit an explainable RiskAssessment."""
    findings: list[FindingResult] = []
    missing_checks: list[str] = []

    # Track expected core checks for evidence coverage ratio (missing != safe)
    expected_checks = [
        ("url_validation", url_analysis is not None),
        (
            "dns_inspection",
            dns_result is not None and dns_result.status == EvidenceCollectionStatus.COLLECTED,
        ),
        (
            "tls_inspection",
            tls_result is not None
            and tls_result.status
            in (EvidenceCollectionStatus.COLLECTED, EvidenceCollectionStatus.NOT_APPLICABLE),
        ),
        (
            "sandbox_inspection",
            sandbox_status == EvidenceCollectionStatus.COLLECTED,
        ),
        (
            "threat_intelligence",
            threat_intel is not None
            and threat_intel.status == EvidenceCollectionStatus.COLLECTED,
        ),
    ]
    completed_checks = sum(1 for _, ok in expected_checks if ok)
    for name, ok in expected_checks:
        if not ok:
            missing_checks.append(name)
    coverage = round(completed_checks / len(expected_checks), 2)

    # 1. Pre-flight or egress SSRF blocks
    if ssrf_block_reason:
        findings.append(
            FindingResult(
                name="Blocked Unsafe Network Target (SSRF Protection)",
                category="network_security",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                score_impact=45,
                explanation=f"SafeScope blocked access to this URL before connection: {ssrf_block_reason}",
                supporting_evidence={"reason": ssrf_block_reason},
                recommended_action="Do not open this link; it targets a restricted, private, loopback, or metadata address.",
            )
        )

    if blocked_egress_count > 0:
        findings.append(
            FindingResult(
                name="Sandbox Blocked Restricted Outbound Requests",
                category="network_security",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                score_impact=min(40, 20 + blocked_egress_count * 5),
                explanation=(
                    f"The page attempted {blocked_egress_count} request(s) to restricted "
                    "or private destinations blocked by the egress proxy."
                ),
                supporting_evidence={"blocked_request_count": blocked_egress_count},
                recommended_action="Treat this URL as highly suspicious; legitimate public sites should not probe internal addresses.",
            )
        )

    # 2. Static URL patterns
    if url_analysis is not None:
        pattern_rules: dict[str, tuple[str, FindingSeverity, FindingConfidence, int, str, str]] = {
            "userinfo_at_authority": (
                "Authority '@' Trick in URL",
                FindingSeverity.HIGH,
                FindingConfidence.HIGH,
                25,
                "The URL contains userinfo before '@', a common technique to disguise the true destination host.",
                "Verify the actual hostname appearing after '@' before trusting this link.",
            ),
            "obfuscated_ip_encoding": (
                "Obfuscated IP Address Encoding",
                FindingSeverity.HIGH,
                FindingConfidence.HIGH,
                30,
                "The hostname uses non-canonical integer, hex, octal, or shorthand IP encoding.",
                "Avoid opening obfuscated IP URLs; they are commonly used to evade filters.",
            ),
            "ip_based_url": (
                "Direct IP-Based URL",
                FindingSeverity.MODERATE,
                FindingConfidence.HIGH,
                20,
                "The URL connects directly to a numeric IP address instead of a registered domain name.",
                "Exercise caution; legitimate web services rarely ask users to visit bare IP links.",
            ),
            "mixed_script_homograph": (
                "Mixed-Script Homograph Indicator",
                FindingSeverity.HIGH,
                FindingConfidence.HIGH,
                35,
                "The decoded domain mixes characters from multiple Unicode scripts, suggesting a lookalike attack.",
                "Compare the ASCII punycode domain carefully against the official domain.",
            ),
            "punycode_idn_hostname": (
                "Punycode / Internationalized Domain",
                FindingSeverity.LOW,
                FindingConfidence.MEDIUM,
                10,
                "The hostname uses punycode encoding (xn--), which can be legitimate or abused for visual spoofing.",
                "Confirm the domain spelling and organization identity independently.",
            ),
            "brand_keyword_in_subdomain": (
                "Brand Keyword in Subdomain",
                FindingSeverity.HIGH,
                FindingConfidence.HIGH,
                30,
                f"Subdomain contains known brand name(s) ({', '.join(url_analysis.brand_subdomain_hits)}) unrelated to registrable domain '{url_analysis.registrable_domain}'.",
                "Navigate directly to the brand's official domain instead of following this link.",
            ),
            "high_risk_tld": (
                "Frequently Abused Top-Level Domain",
                FindingSeverity.LOW,
                FindingConfidence.LOW,
                10,
                f"Top-level domain '.{url_analysis.tld}' is frequently associated with disposable phishing sites.",
                "Verify the sender and domain reputation before interacting.",
            ),
            "insecure_http_transport": (
                "Insecure HTTP Transport",
                FindingSeverity.LOW,
                FindingConfidence.HIGH,
                12,
                "The submitted URL uses unencrypted HTTP rather than HTTPS.",
                "Never enter credentials or personal data over unencrypted HTTP.",
            ),
            "excessive_subdomain_depth": (
                "Excessive Subdomain Nesting",
                FindingSeverity.LOW,
                FindingConfidence.MEDIUM,
                8,
                f"The hostname has {url_analysis.subdomain_depth} nested subdomain levels, often used to obscure the true domain.",
                "Check the rightmost registrable domain carefully.",
            ),
            "excessive_url_length": (
                "Unusually Long URL",
                FindingSeverity.LOW,
                FindingConfidence.LOW,
                6,
                "The URL length exceeds 120 characters, which can be used to hide suspicious parameters or destinations.",
                "Inspect the full destination and query parameters carefully.",
            ),
            "heavy_percent_encoding": (
                "Heavy URL Percent-Encoding",
                FindingSeverity.LOW,
                FindingConfidence.MEDIUM,
                8,
                "The URL contains frequent percent-encoded characters that may obscure payloads or redirect targets.",
                "Do not click obfuscated links from untrusted messages.",
            ),
            "non_standard_port": (
                "Non-Standard Web Port",
                FindingSeverity.MODERATE,
                FindingConfidence.MEDIUM,
                12,
                f"The URL targets non-standard port {url_analysis.port}.",
                "Confirm that the service legitimately operates on this port.",
            ),
            "sensitive_path_keywords": (
                "Credential or Account Action Keywords in URL",
                FindingSeverity.LOW,
                FindingConfidence.LOW,
                6,
                "The URL path or query contains keywords associated with login, account verification, or payment actions.",
                "Verify the domain before entering any credentials.",
            ),
        }
        for pattern in url_analysis.suspicious_patterns:
            rule = pattern_rules.get(pattern)
            if rule is not None:
                name, severity, confidence, impact, explanation, action = rule
                findings.append(
                    FindingResult(
                        name=name,
                        category="url_intelligence",
                        severity=severity,
                        confidence=confidence,
                        score_impact=impact,
                        explanation=explanation,
                        supporting_evidence={
                            "pattern": pattern,
                            "hostname": url_analysis.ascii_hostname,
                        },
                        recommended_action=action,
                    )
                )

    # 3. TLS certificate findings
    if tls_result is not None and tls_result.status == EvidenceCollectionStatus.COLLECTED:
        if tls_result.hostname_verified is False:
            findings.append(
                FindingResult(
                    name="TLS Certificate Verification Failed",
                    category="transport_security",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.HIGH,
                    score_impact=30,
                    explanation=tls_result.error_reason or "TLS certificate could not be verified.",
                    supporting_evidence=tls_result.to_payload(),
                    recommended_action="Do not enter sensitive information on a site with an invalid certificate.",
                )
            )
        if tls_result.is_expired is True:
            findings.append(
                FindingResult(
                    name="Expired TLS Certificate",
                    category="transport_security",
                    severity=FindingSeverity.MODERATE,
                    confidence=FindingConfidence.HIGH,
                    score_impact=15,
                    explanation="The site's TLS certificate has expired.",
                    supporting_evidence={"not_after": tls_result.not_after},
                    recommended_action="Avoid submitting sensitive data until the certificate is renewed.",
                )
            )
        if tls_result.is_self_signed is True:
            findings.append(
                FindingResult(
                    name="Self-Signed TLS Certificate",
                    category="transport_security",
                    severity=FindingSeverity.MODERATE,
                    confidence=FindingConfidence.HIGH,
                    score_impact=18,
                    explanation="The TLS certificate is self-signed and not issued by a trusted certificate authority.",
                    supporting_evidence={"subject": tls_result.subject, "issuer": tls_result.issuer},
                    recommended_action="Verify authenticity through a separate trusted channel.",
                )
            )

    # 4. Sandbox behavioural findings
    if redirect_count >= 3:
        findings.append(
            FindingResult(
                name="Multi-Hop Redirect Chain",
                category="behaviour",
                severity=FindingSeverity.MODERATE if redirect_count < 5 else FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                score_impact=min(25, 10 + (redirect_count - 2) * 5),
                explanation=f"The URL traversed {redirect_count} redirect hops before reaching its final destination.",
                supporting_evidence={"redirect_count": redirect_count},
                recommended_action="Review each hop in the redirect chain before trusting the final page.",
            )
        )

    if external_domain_count >= 8:
        findings.append(
            FindingResult(
                name="High External Domain Fan-Out",
                category="network_behaviour",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                score_impact=8,
                explanation=f"The page contacted {external_domain_count} distinct external domains during load.",
                supporting_evidence={"external_domain_count": external_domain_count},
                recommended_action="Inspect external resource domains in Evidence Details.",
            )
        )

    if browser_error_count >= 5:
        findings.append(
            FindingResult(
                name="Elevated Browser Console / Runtime Errors",
                category="behaviour",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.LOW,
                score_impact=0,
                explanation=f"{browser_error_count} JavaScript or browser error(s) were captured (informational only).",
                supporting_evidence={"browser_error_count": browser_error_count},
                recommended_action="Review error context if page content appeared incomplete.",
            )
        )

    # 5. Phishing & impersonation findings
    if phishing is not None:
        if phishing.lookalike_brands:
            brands = ", ".join(item["brand"] for item in phishing.lookalike_brands)
            findings.append(
                FindingResult(
                    name="Potential Brand Lookalike Domain",
                    category="phishing",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    score_impact=35,
                    explanation=f"Domain resembles known brand(s): {brands}.",
                    supporting_evidence=phishing.lookalike_brands,
                    recommended_action="Do not enter credentials; visit the official brand site directly.",
                )
            )
        if phishing.title_brand_mismatches:
            brands = ", ".join(phishing.title_brand_mismatches)
            findings.append(
                FindingResult(
                    name="Brand Impersonation in Page Title",
                    category="phishing",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    score_impact=25,
                    explanation=f"Page title references known brand(s) ({brands}) that do not match the hosting domain.",
                    supporting_evidence={"matched_brands": phishing.title_brand_mismatches},
                    recommended_action="Confirm you are on the genuine domain before signing in.",
                )
            )
        if phishing.cross_origin_form_actions:
            findings.append(
                FindingResult(
                    name="Cross-Origin Credential Form Submission",
                    category="phishing",
                    severity=FindingSeverity.CRITICAL,
                    confidence=FindingConfidence.HIGH,
                    score_impact=40,
                    explanation="A password form submits credentials to a different domain than the hosting page.",
                    supporting_evidence={"target_hosts": phishing.cross_origin_form_actions},
                    recommended_action="Do not submit this form; cross-origin credential submission is a strong phishing indicator.",
                )
            )
        elif phishing.credential_forms:
            findings.append(
                FindingResult(
                    name="Credential Input Form Detected",
                    category="phishing",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    score_impact=8,
                    explanation="The page contains a password input field. Login forms can be legitimate or phishing depending on context.",
                    supporting_evidence=phishing.credential_forms,
                    recommended_action="Verify domain ownership and HTTPS certificate validity before entering credentials.",
                )
            )
        if phishing.insecure_password_forms > 0:
            findings.append(
                FindingResult(
                    name="Password Form Over Unencrypted HTTP",
                    category="phishing",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.HIGH,
                    score_impact=30,
                    explanation="A password input form is served or submits over unencrypted HTTP.",
                    supporting_evidence={"insecure_password_forms": phishing.insecure_password_forms},
                    recommended_action="Never enter passwords on an unencrypted page.",
                )
            )
        if phishing.urgency_phrases_found:
            findings.append(
                FindingResult(
                    name="Social Engineering Urgency Language",
                    category="content",
                    severity=FindingSeverity.MODERATE,
                    confidence=FindingConfidence.MEDIUM,
                    score_impact=min(20, 8 + len(phishing.urgency_phrases_found) * 4),
                    explanation="Page content includes urgency phrases commonly used in phishing lures.",
                    supporting_evidence={"phrases": phishing.urgency_phrases_found},
                    recommended_action="Verify account alerts through official channels, not via emailed links.",
                )
            )
        if phishing.suspicious_downloads:
            findings.append(
                FindingResult(
                    name="Potentially Risky Download Attempt",
                    category="malware_delivery",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    score_impact=30,
                    explanation="The page triggered download of an executable, script, or archive file (quarantined and never executed).",
                    supporting_evidence={"filenames": phishing.suspicious_downloads},
                    recommended_action="Do not download or run unexpected files from untrusted links.",
                )
            )
        elif download_count > 0:
            findings.append(
                FindingResult(
                    name="Unexpected File Download Triggered",
                    category="malware_delivery",
                    severity=FindingSeverity.MODERATE,
                    confidence=FindingConfidence.MEDIUM,
                    score_impact=15,
                    explanation=f"The page initiated {download_count} download attempt(s) during passive inspection.",
                    supporting_evidence={"download_count": download_count},
                    recommended_action="Review download metadata before trusting this site.",
                )
            )

    # 6. External threat intelligence
    if threat_intel is not None and threat_intel.status == EvidenceCollectionStatus.COLLECTED:
        if threat_intel.matched is True:
            findings.append(
                FindingResult(
                    name="Known Malicious Domain Match",
                    category="threat_intelligence",
                    severity=FindingSeverity.CRITICAL,
                    confidence=FindingConfidence.HIGH,
                    score_impact=70,
                    explanation=f"Domain matched configured threat intelligence blocklist ({threat_intel.matched_entry}).",
                    supporting_evidence=threat_intel.to_payload(),
                    recommended_action="Block access to this domain and do not interact with its content.",
                )
            )

    raw_score = sum(f.score_impact for f in findings)
    score = max(0, min(100, raw_score))
    classification = classify_score(score, coverage)

    if classification == RiskClassification.INCONCLUSIVE:
        summary = (
            f"Risk score is {score}/100, but classification is INCONCLUSIVE because only "
            f"{int(coverage * 100)}% of expected checks collected evidence "
            f"(missing: {', '.join(missing_checks) or 'none'})."
        )
    elif missing_checks:
        summary = (
            f"Risk score is {score}/100 ({classification.value.upper()}) based on "
            f"{len(findings)} finding(s) with {int(coverage * 100)}% evidence coverage "
            f"(missing: {', '.join(missing_checks)})."
        )
    else:
        summary = (
            f"Risk score is {score}/100 ({classification.value.upper()}) based on "
            f"{len(findings)} finding(s) with full evidence coverage."
        )

    return RiskAssessment(
        risk_score=score,
        risk_classification=classification,
        evidence_coverage=coverage,
        findings=sorted(findings, key=lambda f: f.score_impact, reverse=True),
        missing_checks=missing_checks,
        summary_text=summary,
    )
