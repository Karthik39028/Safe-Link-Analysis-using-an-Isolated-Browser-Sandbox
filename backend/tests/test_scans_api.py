"""API integration tests for scans, pagination, evidence, dashboard stats, and sandbox flags."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.main import create_app
from app.models import (
    Base,
    EvidenceCollectionStatus,
    RiskClassification,
    ScanStatus,
    get_db,
)
from app.services.sandbox_orchestrator.manager import SandboxManager, SandboxResult
from app.services.scan_service import execute_scan_pipeline


def _make_test_env() -> tuple[TestClient, sessionmaker[Session]]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fks(conn: object, _: object) -> None:
        cur = conn.cursor()  # type: ignore[attr-defined]
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    settings = Settings(_env_file=None, APP_ENV="testing")
    app = create_app(settings=settings)

    def _override_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app, raise_server_exceptions=False), factory


def test_create_scan_rejects_invalid_scheme() -> None:
    client, _ = _make_test_env()
    with client:
        resp = client.post("/api/v1/scans", json={"url": "file:///etc/passwd"})
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "INVALID_URL"


def test_create_scan_enqueues_and_pipeline_persists_full_results() -> None:
    client, factory = _make_test_env()

    fake_task = MagicMock()
    fake_task.id = "celery-test-id-001"

    with client, patch("app.api.v1.endpoints.scans.run_url_scan.delay", return_value=fake_task):
        create_resp = client.post("/api/v1/scans", json={"url": "https://example.com"})
        assert create_resp.status_code == 202
        created = create_resp.json()
        scan_id = created["scan_id"]
        assert created["status"] == "queued"
        assert created["celery_task_id"] == "celery-test-id-001"

        # Execute pipeline with controlled sandbox stub (isolated unit/API test)
        fake_sandbox = MagicMock(spec=SandboxManager)
        fake_sandbox.inspect_url.return_value = SandboxResult(
            status=EvidenceCollectionStatus.COLLECTED,
            final_url="https://example.com/",
            http_status_code=200,
            page_title="Example Domain",
            page_text="Harmless page text.",
            forms=[],
            external_links=[],
            script_sources=[],
            external_domains=[],
            redirects=[],
            network_requests=[
                {
                    "method": "GET",
                    "url": "https://example.com/",
                    "domain": "example.com",
                    "resource_type": "document",
                    "status_code": 200,
                    "is_external": False,
                    "blocked": False,
                }
            ],
            browser_errors=[],
            downloads=[],
            blocked_egress_count=0,
            container_name="safescope-scan-test",
            cleanup_confirmed=True,
        )

        from uuid import UUID

        with (
            factory() as db,
            patch(
                "app.services.scan_service.resolve_and_validate_host",
                return_value=["93.184.216.34"],
            ),
            patch("app.services.scan_service.inspect_dns") as mock_dns,
            patch("app.services.scan_service.inspect_tls") as mock_tls,
        ):
            from app.services.url_intelligence.dns_tls import DnsResult, TlsResult

            mock_dns.return_value = DnsResult(
                status=EvidenceCollectionStatus.COLLECTED,
                a_records=["93.184.216.34"],
            )
            mock_tls.return_value = TlsResult(
                status=EvidenceCollectionStatus.COLLECTED,
                hostname_verified=True,
                is_expired=False,
                is_self_signed=False,
            )
            execute_scan_pipeline(
                db,
                UUID(scan_id),
                settings=Settings(_env_file=None, APP_ENV="testing"),
                sandbox_manager=fake_sandbox,
            )

        status_resp = client.get(f"/api/v1/scans/{scan_id}/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == ScanStatus.COMPLETED.value

        detail_resp = client.get(f"/api/v1/scans/{scan_id}")
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["risk_classification"] == RiskClassification.LOW.value
        assert detail["page_title"] == "Example Domain"
        assert len(detail["network_requests"]) == 1
        assert len(detail["evidence_records"]) >= 4

        evidence_resp = client.get(
            f"/api/v1/scans/{scan_id}/evidence",
            params={"collection_status": "unavailable"},
        )
        assert evidence_resp.status_code == 200
        assert any(
            item["source_module"].startswith("threat_intel:")
            for item in evidence_resp.json()
        )

        history_resp = client.get("/api/v1/scans", params={"search": "example.com"})
        assert history_resp.status_code == 200
        assert history_resp.json()["total"] == 1

        stats_resp = client.get("/api/v1/dashboard/stats")
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        assert stats["total_scans"] == 1
        assert stats["low_risk_scans"] == 1


def test_sandbox_manager_command_enforces_hardening_flags() -> None:
    mgr = SandboxManager(Settings(_env_file=None))
    cmd = mgr.build_docker_command("https://example.com", "safescope-scan-abc")
    joined = " ".join(cmd)

    assert "create" in cmd
    assert "--rm" not in cmd
    assert "--user" in cmd and "10001:10001" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--privileged" not in cmd
    assert "docker.sock" not in joined
    assert "noexec,nosuid,nodev" in joined
    assert "--network" in cmd
    assert "--memory=1024m" in cmd
    assert "--pids-limit=256" in cmd
