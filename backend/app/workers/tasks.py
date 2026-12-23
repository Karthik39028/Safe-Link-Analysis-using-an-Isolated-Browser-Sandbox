"""Background Celery tasks for Stage 1B worker verification and URL scanning."""

from datetime import datetime, timezone
from uuid import UUID

from app.models.session import get_session_factory
from app.services.scan_service import execute_scan_pipeline
from app.workers.celery_app import celery_app


@celery_app.task(name="safescope.workers.ping")
def ping_worker() -> dict[str, str]:
    """Minimal diagnostic task proving real Redis broker + Celery worker roundtrip."""
    return {
        "status": "ok",
        "worker": "safescope",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@celery_app.task(name="safescope.workers.run_scan")
def run_url_scan(scan_id: str) -> dict[str, object]:
    """Execute the full isolated URL inspection pipeline for a queued Scan."""
    parsed_id = UUID(scan_id)
    session_factory = get_session_factory()
    with session_factory() as session:
        scan = execute_scan_pipeline(session, parsed_id)
        return {
            "scan_id": str(scan.id),
            "status": scan.status.value,
            "risk_score": scan.risk_score,
            "risk_classification": (
                scan.risk_classification.value if scan.risk_classification else None
            ),
        }
