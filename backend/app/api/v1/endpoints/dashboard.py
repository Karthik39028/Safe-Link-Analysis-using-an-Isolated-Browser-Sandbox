"""Dashboard statistics API endpoint backed by real PostgreSQL aggregates."""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.scan import RiskClassification, Scan, ScanStatus
from app.models.session import get_db
from app.schemas.scan import (
    DashboardStatsResponse,
    RiskDistributionBucket,
    ScanSummaryResponse,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get(
    "/stats",
    response_model=DashboardStatsResponse,
    summary="Get real-time dashboard scan metrics",
)
def get_dashboard_stats(
    db: Session = Depends(get_db),
) -> DashboardStatsResponse:
    """Aggregate actual scan counts, risk distribution, and recent activity."""
    total_scans = int(db.scalar(select(func.count(Scan.id))) or 0)

    risk_rows = db.execute(
        select(Scan.risk_classification, func.count(Scan.id))
        .where(Scan.risk_classification.is_not(None))
        .group_by(Scan.risk_classification)
    ).all()
    risk_counts: dict[str, int] = {
        (row[0].value if hasattr(row[0], "value") else str(row[0])): int(row[1])
        for row in risk_rows
    }

    low = risk_counts.get(RiskClassification.LOW.value, 0)
    moderate = risk_counts.get(RiskClassification.MODERATE.value, 0)
    high = risk_counts.get(RiskClassification.HIGH.value, 0)
    critical = risk_counts.get(RiskClassification.CRITICAL.value, 0)
    inconclusive = risk_counts.get(RiskClassification.INCONCLUSIVE.value, 0)

    active_statuses = (
        ScanStatus.QUEUED,
        ScanStatus.VALIDATING,
        ScanStatus.ANALYZING_STATIC,
        ScanStatus.SANDBOXING,
        ScanStatus.CORRELATING,
    )
    active_scans = int(
        db.scalar(select(func.count(Scan.id)).where(Scan.status.in_(active_statuses))) or 0
    )

    failed_or_blocked = int(
        db.scalar(
            select(func.count(Scan.id)).where(
                Scan.status.in_((ScanStatus.FAILED, ScanStatus.BLOCKED, ScanStatus.TIMED_OUT))
            )
        )
        or 0
    )

    recent_rows = db.scalars(
        select(Scan).order_by(Scan.created_at.desc()).limit(6)
    ).all()

    return DashboardStatsResponse(
        total_scans=total_scans,
        low_risk_scans=low,
        moderate_risk_scans=moderate,
        high_risk_scans=high,
        critical_risk_scans=critical,
        inconclusive_scans=inconclusive,
        active_scans=active_scans,
        failed_or_blocked_scans=failed_or_blocked,
        risk_distribution=[
            RiskDistributionBucket(category="Low", count=low),
            RiskDistributionBucket(category="Moderate", count=moderate),
            RiskDistributionBucket(category="High", count=high),
            RiskDistributionBucket(category="Critical", count=critical),
            RiskDistributionBucket(category="Inconclusive", count=inconclusive),
        ],
        recent_scans=[ScanSummaryResponse.model_validate(row) for row in recent_rows],
    )
