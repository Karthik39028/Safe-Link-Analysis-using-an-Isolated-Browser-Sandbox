"""Database model, constraint, cascade, and PostgreSQL integration tests."""

import pytest
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.models import (
    Base,
    DownloadArtifact,
    EvidenceCollectionStatus,
    EvidenceRecord,
    NetworkRequest,
    RedirectHop,
    RiskClassification,
    Scan,
    ScanStatus,
    check_database_connection,
    create_db_engine,
)


def _sqlite_session() -> Session:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_connection: object, _: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_expected_tables_registered_in_metadata() -> None:
    expected = {
        "scans",
        "evidence_records",
        "redirect_hops",
        "network_requests",
        "download_artifacts",
    }
    assert expected.issubset(Base.metadata.tables.keys())


def test_scan_lifecycle_crud_and_cascade_delete() -> None:
    with _sqlite_session() as session:
        scan = Scan(
            submitted_url="https://example.com/login",
            normalized_url="https://example.com/login",
            domain="example.com",
            status=ScanStatus.COMPLETED,
            risk_score=72,
            risk_classification=RiskClassification.CRITICAL,
            evidence_coverage=0.75,
            risk_summary={"factors": ["cross_origin_form"]},
        )
        scan.evidence_records.append(
            EvidenceRecord(
                source_module="threat_intel:virustotal",
                evidence_type="reputation",
                collection_status=EvidenceCollectionStatus.UNAVAILABLE,
                error_reason="Provider not configured",
            )
        )
        scan.redirect_hops.append(
            RedirectHop(
                hop_index=0,
                from_url="http://example.com",
                to_url="https://example.com/login",
                status_code=302,
                resolved_ip="93.184.216.34",
                blocked=False,
            )
        )
        scan.network_requests.append(
            NetworkRequest(
                method="GET",
                url="https://example.com/login",
                domain="example.com",
                resource_type="document",
                status_code=200,
                is_external=False,
                blocked=False,
            )
        )
        scan.downloads.append(
            DownloadArtifact(
                filename="fixture.bin",
                mime_type="application/octet-stream",
                size_bytes=128,
                sha256="a" * 64,
                quarantined=True,
            )
        )

        session.add(scan)
        session.commit()
        scan_id = scan.id

        fetched = session.get(Scan, scan_id)
        assert fetched is not None
        assert fetched.status == ScanStatus.COMPLETED
        assert fetched.risk_score == 72
        assert len(fetched.evidence_records) == 1
        assert (
            fetched.evidence_records[0].collection_status
            == EvidenceCollectionStatus.UNAVAILABLE
        )
        assert len(fetched.redirect_hops) == 1
        assert len(fetched.network_requests) == 1
        assert len(fetched.downloads) == 1

        session.delete(fetched)
        session.commit()

        assert session.scalars(select(EvidenceRecord)).all() == []
        assert session.scalars(select(RedirectHop)).all() == []
        assert session.scalars(select(NetworkRequest)).all() == []
        assert session.scalars(select(DownloadArtifact)).all() == []


def test_risk_score_check_constraint_rejects_out_of_range() -> None:
    with _sqlite_session() as session:
        invalid_scan = Scan(
            submitted_url="https://example.com",
            status=ScanStatus.FAILED,
            risk_score=150,
        )
        session.add(invalid_scan)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_database_check_fails_safely_without_leaking_credentials() -> None:
    secret_pw = "super_secret_unreachable_db_pw"
    bad_settings = Settings(
        _env_file=None,
        DATABASE_URL=f"postgresql+psycopg://baduser:{secret_pw}@127.0.0.1:1/nodb",
    )
    ok, detail = check_database_connection(bad_settings, connect_timeout_seconds=1)
    assert ok is False
    assert detail is not None
    assert secret_pw not in detail
    assert "baduser" not in detail


def test_live_postgresql_roundtrip() -> None:
    settings = Settings(_env_file=None)
    ok, _ = check_database_connection(settings, connect_timeout_seconds=1)
    if not ok:
        pytest.skip("PostgreSQL not reachable in this environment")

    engine = create_db_engine(settings, connect_timeout_seconds=2)
    try:
        tables = set(inspect(engine).get_table_names())
        if "scans" not in tables:
            pytest.skip("PostgreSQL reachable but Alembic migrations not yet applied")

        with sessionmaker(bind=engine, expire_on_commit=False)() as session:
            scan = Scan(
                submitted_url="https://fixture.example.test/stage1b",
                domain="fixture.example.test",
                status=ScanStatus.QUEUED,
            )
            scan.evidence_records.append(
                EvidenceRecord(
                    source_module="stage1b_integration_test",
                    evidence_type="smoke",
                    collection_status=EvidenceCollectionStatus.COLLECTED,
                    payload={"fixture": True},
                )
            )
            session.add(scan)
            session.commit()
            scan_id = scan.id

            loaded = session.get(Scan, scan_id)
            assert loaded is not None
            assert loaded.domain == "fixture.example.test"
            assert len(loaded.evidence_records) == 1

            session.delete(loaded)
            session.commit()
            assert session.get(Scan, scan_id) is None
    finally:
        engine.dispose()
