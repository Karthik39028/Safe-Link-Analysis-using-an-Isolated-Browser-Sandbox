"""Orchestrates the end-to-end URL analysis pipeline inside Celery workers."""

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.models.scan import (
    DownloadArtifact,
    EvidenceCollectionStatus,
    EvidenceRecord,
    Finding,
    NetworkRequest,
    RedirectHop,
    Scan,
    ScanStatus,
)
from app.services.phishing.analyzer import analyze_phishing_indicators
from app.services.risk_engine.engine import evaluate_risk
from app.services.sandbox_orchestrator.manager import SandboxManager, SandboxResult
from app.services.threat_intel.provider import check_threat_intelligence
from app.services.url_intelligence.dns_tls import DnsResult, TlsResult, inspect_dns, inspect_tls
from app.services.url_intelligence.network_policy import (
    BlockedTargetError,
    resolve_and_validate_host,
)
from app.services.url_intelligence.validator import (
    InvalidUrlError,
    UrlAnalysis,
    validate_and_normalize_url,
)

logger = get_logger("scan_service")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _persist_assessment(session: Session, scan: Scan, assessment: object) -> None:
    from app.services.risk_engine.engine import RiskAssessment

    assert isinstance(assessment, RiskAssessment)
    scan.risk_score = assessment.risk_score
    scan.risk_classification = assessment.risk_classification
    scan.evidence_coverage = assessment.evidence_coverage
    scan.risk_summary = assessment.to_summary_dict()
    for item in assessment.findings:
        session.add(
            Finding(
                scan_id=scan.id,
                name=item.name[:200],
                category=item.category[:64],
                severity=item.severity,
                confidence=item.confidence,
                score_impact=item.score_impact,
                explanation=item.explanation,
                supporting_evidence=item.supporting_evidence,
                recommended_action=item.recommended_action,
            )
        )


def execute_scan_pipeline(
    session: Session,
    scan_id: UUID,
    *,
    settings: Settings | None = None,
    sandbox_manager: SandboxManager | None = None,
) -> Scan:
    """Run validation, URL intelligence, isolated sandbox, phishing, and risk scoring."""
    active_settings = settings or get_settings()
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found.")

    scan.status = ScanStatus.VALIDATING
    scan.started_at = _utc_now()
    session.commit()

    url_analysis: UrlAnalysis | None = None
    dns_result: DnsResult | None = None
    tls_result: TlsResult | None = None
    sandbox_result: SandboxResult | None = None
    ssrf_block_reason: str | None = None
    validated_ips: list[str] = []

    try:
        # 1. URL validation & static lexical intelligence
        try:
            url_analysis = validate_and_normalize_url(scan.submitted_url)
            scan.normalized_url = url_analysis.normalized_url
            scan.domain = url_analysis.registrable_domain
            session.add(
                EvidenceRecord(
                    scan_id=scan.id,
                    source_module="url_intelligence",
                    evidence_type="url_analysis",
                    collection_status=EvidenceCollectionStatus.COLLECTED,
                    payload=url_analysis.to_evidence_payload(),
                )
            )
        except InvalidUrlError as exc:
            session.add(
                EvidenceRecord(
                    scan_id=scan.id,
                    source_module="url_intelligence",
                    evidence_type="url_analysis",
                    collection_status=EvidenceCollectionStatus.BLOCKED,
                    error_reason=str(exc),
                )
            )
            assessment = evaluate_risk(
                url_analysis=None,
                dns_result=None,
                tls_result=None,
                sandbox_status=EvidenceCollectionStatus.NOT_APPLICABLE,
                redirect_count=0,
                blocked_egress_count=0,
                external_domain_count=0,
                browser_error_count=0,
                download_count=0,
                phishing=None,
                threat_intel=None,
                ssrf_block_reason=str(exc),
            )
            _persist_assessment(session, scan, assessment)
            scan.status = ScanStatus.BLOCKED
            scan.error_message = str(exc)
            scan.completed_at = _utc_now()
            session.commit()
            return scan

        # 2. Pre-flight SSRF policy + DNS resolution validation
        scan.status = ScanStatus.ANALYZING_STATIC
        session.commit()

        try:
            validated_ips = resolve_and_validate_host(
                url_analysis.ascii_hostname,
                url_analysis.port,
                allow_test_target=active_settings.SANDBOX_ALLOW_TEST_TARGET,
            )
        except BlockedTargetError as exc:
            ssrf_block_reason = exc.reason
            session.add(
                EvidenceRecord(
                    scan_id=scan.id,
                    source_module="network_policy",
                    evidence_type="ssrf_preflight",
                    collection_status=EvidenceCollectionStatus.BLOCKED,
                    payload={"hostname": exc.target},
                    error_reason=exc.reason,
                )
            )
            assessment = evaluate_risk(
                url_analysis=url_analysis,
                dns_result=None,
                tls_result=None,
                sandbox_status=EvidenceCollectionStatus.BLOCKED,
                redirect_count=0,
                blocked_egress_count=1,
                external_domain_count=0,
                browser_error_count=0,
                download_count=0,
                phishing=None,
                threat_intel=None,
                ssrf_block_reason=ssrf_block_reason,
            )
            _persist_assessment(session, scan, assessment)
            scan.status = ScanStatus.BLOCKED
            scan.error_message = f"Blocked by SSRF protection: {exc.reason}"
            scan.completed_at = _utc_now()
            session.commit()
            return scan
        except ValueError as exc:
            dns_result = DnsResult(
                status=EvidenceCollectionStatus.FAILED,
                error_reason=str(exc),
            )

        # 3. DNS A/AAAA/CNAME inspection
        if dns_result is None:
            dns_result = inspect_dns(url_analysis.ascii_hostname)
        session.add(
            EvidenceRecord(
                scan_id=scan.id,
                source_module="url_intelligence",
                evidence_type="dns_records",
                collection_status=dns_result.status,
                payload=dns_result.to_payload(),
                error_reason=dns_result.error_reason,
            )
        )

        # 4. IP-pinned TLS certificate inspection
        if validated_ips:
            tls_result = inspect_tls(
                url_analysis.ascii_hostname,
                url_analysis.port,
                validated_ips[0],
                url_analysis.scheme,
            )
        else:
            tls_result = TlsResult(
                status=(
                    EvidenceCollectionStatus.NOT_APPLICABLE
                    if url_analysis.scheme != "https"
                    else EvidenceCollectionStatus.UNAVAILABLE
                ),
                error_reason=(
                    "Plain HTTP target."
                    if url_analysis.scheme != "https"
                    else "No validated IP available for TLS inspection."
                ),
            )
        session.add(
            EvidenceRecord(
                scan_id=scan.id,
                source_module="url_intelligence",
                evidence_type="tls_certificate",
                collection_status=tls_result.status,
                payload=tls_result.to_payload(),
                error_reason=tls_result.error_reason,
            )
        )

        # 5. Threat intelligence check (honest unavailable state when unconfigured)
        threat_intel = check_threat_intelligence(
            url_analysis.registrable_domain,
            blocklist_path=active_settings.THREAT_INTEL_BLOCKLIST_PATH,
        )
        session.add(
            EvidenceRecord(
                scan_id=scan.id,
                source_module=f"threat_intel:{threat_intel.provider}",
                evidence_type="domain_reputation",
                collection_status=threat_intel.status,
                payload=threat_intel.to_payload(),
                error_reason=threat_intel.error_reason,
            )
        )
        session.commit()

        # 6. Isolated Docker Chromium browser sandbox inspection
        scan.status = ScanStatus.SANDBOXING
        session.commit()

        manager = sandbox_manager or SandboxManager(active_settings)
        sandbox_result = manager.inspect_url(url_analysis.normalized_url)

        scan.final_url = sandbox_result.final_url or url_analysis.normalized_url
        scan.http_status_code = sandbox_result.http_status_code
        if sandbox_result.page_title:
            scan.page_title = sandbox_result.page_title[:512]

        for hop in sandbox_result.redirects:
            session.add(
                RedirectHop(
                    scan_id=scan.id,
                    hop_index=int(hop.get("hop_index", 0)),
                    from_url=str(hop.get("from_url") or ""),
                    to_url=str(hop.get("to_url") or ""),
                    status_code=hop.get("status_code"),  # type: ignore[arg-type]
                    resolved_ip=hop.get("resolved_ip"),  # type: ignore[arg-type]
                    blocked=bool(hop.get("blocked", False)),
                )
            )
        for req in sandbox_result.network_requests:
            session.add(
                NetworkRequest(
                    scan_id=scan.id,
                    method=str(req.get("method") or "GET")[:16],
                    url=str(req.get("url") or ""),
                    domain=str(req.get("domain"))[:255] if req.get("domain") else None,
                    resource_type=(
                        str(req.get("resource_type"))[:64]
                        if req.get("resource_type")
                        else None
                    ),
                    status_code=req.get("status_code"),  # type: ignore[arg-type]
                    is_external=bool(req.get("is_external", False)),
                    blocked=bool(req.get("blocked", False)),
                )
            )
        for dl in sandbox_result.downloads:
            session.add(
                DownloadArtifact(
                    scan_id=scan.id,
                    filename=str(dl.get("filename") or "download.bin")[:255],
                    mime_type=str(dl.get("mime_type"))[:128] if dl.get("mime_type") else None,
                    size_bytes=max(0, int(dl.get("size_bytes") or 0)),
                    sha256=str(dl.get("sha256"))[:64] if dl.get("sha256") else None,
                    quarantined=bool(dl.get("quarantined", True)),
                    blocked_reason=(
                        str(dl.get("blocked_reason")) if dl.get("blocked_reason") else None
                    ),
                )
            )

        session.add(
            EvidenceRecord(
                scan_id=scan.id,
                source_module="browser_sandbox",
                evidence_type="page_inspection",
                collection_status=sandbox_result.status,
                payload={
                    "container_name": sandbox_result.container_name,
                    "cleanup_confirmed": sandbox_result.cleanup_confirmed,
                    "final_url": sandbox_result.final_url,
                    "http_status_code": sandbox_result.http_status_code,
                    "page_title": sandbox_result.page_title,
                    "page_text_excerpt": (sandbox_result.page_text or "")[:1000],
                    "forms": sandbox_result.forms,
                    "external_links": sandbox_result.external_links[:30],
                    "script_sources": sandbox_result.script_sources[:30],
                    "external_domains": sandbox_result.external_domains,
                    "browser_errors": sandbox_result.browser_errors[:25],
                    "blocked_egress_count": sandbox_result.blocked_egress_count,
                    "redirect_count": len(sandbox_result.redirects),
                    "network_request_count": len(sandbox_result.network_requests),
                    "download_count": len(sandbox_result.downloads),
                },
                error_reason=sandbox_result.error_reason,
            )
        )

        # 7. Phishing detection & explainable risk evaluation
        scan.status = ScanStatus.CORRELATING
        session.commit()

        final_scheme = (
            "https"
            if (sandbox_result.final_url or url_analysis.normalized_url).startswith("https://")
            else "http"
        )
        phishing = analyze_phishing_indicators(
            registrable_domain=url_analysis.registrable_domain,
            final_scheme=final_scheme,
            page_title=sandbox_result.page_title,
            page_text=sandbox_result.page_text,
            forms=sandbox_result.forms,
            script_sources=sandbox_result.script_sources,
            downloads=sandbox_result.downloads,
        )
        session.add(
            EvidenceRecord(
                scan_id=scan.id,
                source_module="phishing_analyzer",
                evidence_type="phishing_indicators",
                collection_status=sandbox_result.status,
                payload={
                    "lookalike_brands": phishing.lookalike_brands,
                    "title_brand_mismatches": phishing.title_brand_mismatches,
                    "credential_forms": phishing.credential_forms,
                    "cross_origin_form_actions": phishing.cross_origin_form_actions,
                    "insecure_password_forms": phishing.insecure_password_forms,
                    "urgency_phrases_found": phishing.urgency_phrases_found,
                    "suspicious_downloads": phishing.suspicious_downloads,
                    "external_script_domains": phishing.external_script_domains,
                },
            )
        )

        assessment = evaluate_risk(
            url_analysis=url_analysis,
            dns_result=dns_result,
            tls_result=tls_result,
            sandbox_status=sandbox_result.status,
            redirect_count=len(sandbox_result.redirects),
            blocked_egress_count=sandbox_result.blocked_egress_count,
            external_domain_count=len(sandbox_result.external_domains),
            browser_error_count=len(sandbox_result.browser_errors),
            download_count=len(sandbox_result.downloads),
            phishing=phishing,
            threat_intel=threat_intel,
            ssrf_block_reason=ssrf_block_reason,
        )
        _persist_assessment(session, scan, assessment)

        if sandbox_result.timed_out:
            scan.status = ScanStatus.TIMED_OUT
            scan.error_message = sandbox_result.error_reason
        elif sandbox_result.status == EvidenceCollectionStatus.BLOCKED:
            scan.status = ScanStatus.BLOCKED
            scan.error_message = sandbox_result.error_reason
        else:
            scan.status = ScanStatus.COMPLETED
            if sandbox_result.error_reason and sandbox_result.status != EvidenceCollectionStatus.COLLECTED:
                scan.error_message = sandbox_result.error_reason

        scan.completed_at = _utc_now()
        session.commit()
        logger.info(
            "Scan pipeline completed",
            extra={
                "context": {
                    "scan_id": str(scan.id),
                    "status": scan.status.value,
                    "risk_score": scan.risk_score,
                    "risk_classification": (
                        scan.risk_classification.value if scan.risk_classification else None
                    ),
                }
            },
        )
        return scan
    except Exception as exc:
        session.rollback()
        logger.error(
            "Scan pipeline failed unexpectedly",
            extra={"context": {"scan_id": str(scan_id), "error_type": type(exc).__name__}},
        )
        failed_scan = session.get(Scan, scan_id)
        if failed_scan is not None:
            failed_scan.status = ScanStatus.FAILED
            failed_scan.error_message = f"Scan processing failed ({type(exc).__name__})."
            failed_scan.completed_at = _utc_now()
            session.commit()
            return failed_scan
        raise
