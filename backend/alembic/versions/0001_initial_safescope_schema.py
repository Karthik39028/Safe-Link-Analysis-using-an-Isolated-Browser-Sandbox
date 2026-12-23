"""Initial SafeScope schema: scans, evidence, redirects, network requests, downloads.

Revision ID: 0001_initial_safescope_schema
Revises: None
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_safescope_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("submitted_url", sa.Text(), nullable=False),
        sa.Column("normalized_url", sa.Text(), nullable=True),
        sa.Column("final_url", sa.Text(), nullable=True),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "queued",
                "validating",
                "analyzing_static",
                "sandboxing",
                "correlating",
                "completed",
                "blocked",
                "failed",
                "timed_out",
                name="scan_status",
                native_enum=False,
            ),
            nullable=False,
        ),
        sa.Column("celery_task_id", sa.String(length=255), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column(
            "risk_classification",
            sa.Enum(
                "safe",
                "suspicious",
                "malicious",
                "inconclusive",
                name="risk_classification",
                native_enum=False,
            ),
            nullable=True,
        ),
        sa.Column("evidence_coverage", sa.Float(), nullable=True),
        sa.Column("risk_summary", _JSON_TYPE, nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)",
            name=op.f("ck_scans_risk_score_range"),
        ),
        sa.CheckConstraint(
            "evidence_coverage IS NULL OR (evidence_coverage >= 0.0 AND evidence_coverage <= 1.0)",
            name=op.f("ck_scans_evidence_coverage_range"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
    )
    op.create_index(op.f("ix_scans_celery_task_id"), "scans", ["celery_task_id"], unique=False)
    op.create_index(op.f("ix_scans_domain"), "scans", ["domain"], unique=False)
    op.create_index(
        op.f("ix_scans_risk_classification"), "scans", ["risk_classification"], unique=False
    )
    op.create_index(op.f("ix_scans_status"), "scans", ["status"], unique=False)

    op.create_table(
        "evidence_records",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_module", sa.String(length=100), nullable=False),
        sa.Column("evidence_type", sa.String(length=100), nullable=False),
        sa.Column(
            "collection_status",
            sa.Enum(
                "collected",
                "unavailable",
                "failed",
                "blocked",
                "not_applicable",
                name="evidence_collection_status",
                native_enum=False,
            ),
            nullable=False,
        ),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", _JSON_TYPE, nullable=True),
        sa.Column("error_reason", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_evidence_records_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_records")),
    )
    op.create_index(
        op.f("ix_evidence_records_collection_status"),
        "evidence_records",
        ["collection_status"],
        unique=False,
    )
    op.create_index(op.f("ix_evidence_records_scan_id"), "evidence_records", ["scan_id"], unique=False)
    op.create_index(
        op.f("ix_evidence_records_source_module"),
        "evidence_records",
        ["source_module"],
        unique=False,
    )

    op.create_table(
        "redirect_hops",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("hop_index", sa.Integer(), nullable=False),
        sa.Column("from_url", sa.Text(), nullable=False),
        sa.Column("to_url", sa.Text(), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("resolved_ip", sa.String(length=64), nullable=True),
        sa.Column("blocked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "hop_index >= 0", name=op.f("ck_redirect_hops_hop_index_non_negative")
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_redirect_hops_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_redirect_hops")),
        sa.UniqueConstraint("scan_id", "hop_index", name="scan_hop_index"),
    )
    op.create_index(op.f("ix_redirect_hops_scan_id"), "redirect_hops", ["scan_id"], unique=False)

    op.create_table(
        "network_requests",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("resource_type", sa.String(length=64), nullable=True),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("is_external", sa.Boolean(), nullable=False),
        sa.Column("blocked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_network_requests_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_network_requests")),
    )
    op.create_index(op.f("ix_network_requests_domain"), "network_requests", ["domain"], unique=False)
    op.create_index(
        op.f("ix_network_requests_scan_id"), "network_requests", ["scan_id"], unique=False
    )

    op.create_table(
        "download_artifacts",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("mime_type", sa.String(length=128), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("quarantined", sa.Boolean(), nullable=False),
        sa.Column("blocked_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "size_bytes >= 0", name=op.f("ck_download_artifacts_size_bytes_non_negative")
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_download_artifacts_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_download_artifacts")),
    )
    op.create_index(
        op.f("ix_download_artifacts_scan_id"), "download_artifacts", ["scan_id"], unique=False
    )
    op.create_index(
        op.f("ix_download_artifacts_sha256"), "download_artifacts", ["sha256"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_download_artifacts_sha256"), table_name="download_artifacts")
    op.drop_index(op.f("ix_download_artifacts_scan_id"), table_name="download_artifacts")
    op.drop_table("download_artifacts")

    op.drop_index(op.f("ix_network_requests_scan_id"), table_name="network_requests")
    op.drop_index(op.f("ix_network_requests_domain"), table_name="network_requests")
    op.drop_table("network_requests")

    op.drop_index(op.f("ix_redirect_hops_scan_id"), table_name="redirect_hops")
    op.drop_table("redirect_hops")

    op.drop_index(op.f("ix_evidence_records_source_module"), table_name="evidence_records")
    op.drop_index(op.f("ix_evidence_records_scan_id"), table_name="evidence_records")
    op.drop_index(op.f("ix_evidence_records_collection_status"), table_name="evidence_records")
    op.drop_table("evidence_records")

    op.drop_index(op.f("ix_scans_status"), table_name="scans")
    op.drop_index(op.f("ix_scans_risk_classification"), table_name="scans")
    op.drop_index(op.f("ix_scans_domain"), table_name="scans")
    op.drop_index(op.f("ix_scans_celery_task_id"), table_name="scans")
    op.drop_table("scans")
