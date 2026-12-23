"""Local threat intelligence blocklist lookup with honest unavailable state."""

from dataclasses import dataclass
from pathlib import Path

from app.models.scan import EvidenceCollectionStatus


@dataclass(slots=True)
class ThreatIntelResult:
    """Threat intelligence lookup result distinguishing unavailable from clean."""

    status: EvidenceCollectionStatus
    provider: str
    matched: bool | None = None
    matched_entry: str | None = None
    error_reason: str | None = None

    def to_payload(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "matched": self.matched,
            "matched_entry": self.matched_entry,
        }


def check_threat_intelligence(
    domain: str,
    *,
    blocklist_path: str = "",
) -> ThreatIntelResult:
    """Check an optional configured domain blocklist; never report clean when unconfigured."""
    path_str = blocklist_path.strip()
    if not path_str:
        return ThreatIntelResult(
            status=EvidenceCollectionStatus.UNAVAILABLE,
            provider="local_blocklist",
            matched=None,
            error_reason="No threat intelligence feed or blocklist is configured.",
        )

    path = Path(path_str)
    if not path.is_file():
        return ThreatIntelResult(
            status=EvidenceCollectionStatus.FAILED,
            provider="local_blocklist",
            matched=None,
            error_reason="Configured threat intelligence blocklist file was not found.",
        )

    normalized = domain.strip().lower().rstrip(".")
    try:
        entries = {
            line.strip().lower().rstrip(".")
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
    except OSError:
        return ThreatIntelResult(
            status=EvidenceCollectionStatus.FAILED,
            provider="local_blocklist",
            matched=None,
            error_reason="Failed reading threat intelligence blocklist file.",
        )

    for entry in entries:
        if normalized == entry or normalized.endswith(f".{entry}"):
            return ThreatIntelResult(
                status=EvidenceCollectionStatus.COLLECTED,
                provider="local_blocklist",
                matched=True,
                matched_entry=entry,
            )

    return ThreatIntelResult(
        status=EvidenceCollectionStatus.COLLECTED,
        provider="local_blocklist",
        matched=False,
    )
