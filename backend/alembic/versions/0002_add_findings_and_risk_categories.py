"""Add findings table, page metadata columns, created_at index, and updated risk categories.

Revision ID: 0002_add_findings_and_risk_categories
Revises: 0001_initial_safescope_schema
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_findings_risk_categories"
down_revision: str | None = "0001_initial_safescope_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("scans", sa.Column("page_title", sa.String(length=512), nullable=True))
    op.add_column("scans", sa.Column("http_status_code", sa.Integer(), nullable=True))
    op.create_index(op.f("ix_scans_created_at"), "scans", ["created_at"], unique=False)

    # Drop any pre-existing check constraint on scans.risk_classification (if present)
    op.execute(
        """
        DO $$
        DECLARE r RECORD;
        BEGIN
          FOR r IN (
            SELECT con.conname
            FROM pg_constraint con
            JOIN pg_class rel ON rel.oid = con.conrelid
            WHERE rel.relname = 'scans'
              AND con.contype = 'c'
              AND pg_get_constraintdef(con.oid) LIKE '%risk_classification%'
          ) LOOP
            EXECUTE format('ALTER TABLE scans DROP CONSTRAINT %I', r.conname);
          END LOOP;
        END $$;
        """
    )
    op.create_check_constraint(
        "risk_classification",
        "scans",
        "risk_classification IN ('low', 'moderate', 'high', 'critical', 'inconclusive')",
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column(
            "severity",
            sa.Enum(
                "info",
                "low",
                "moderate",
                "high",
                "critical",
                name="finding_severity",
                native_enum=False,
            ),
            nullable=False,
        ),
        sa.Column(
            "confidence",
            sa.Enum(
                "low",
                "medium",
                "high",
                name="finding_confidence",
                native_enum=False,
            ),
            nullable=False,
        ),
        sa.Column("score_impact", sa.Integer(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("supporting_evidence", _JSON_TYPE, nullable=True),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "score_impact >= 0 AND score_impact <= 100",
            name=op.f("ck_findings_score_impact_range"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_findings_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
    )
    op.create_index(op.f("ix_findings_category"), "findings", ["category"], unique=False)
    op.create_index(op.f("ix_findings_scan_id"), "findings", ["scan_id"], unique=False)
    op.create_index(op.f("ix_findings_severity"), "findings", ["severity"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_findings_severity"), table_name="findings")
    op.drop_index(op.f("ix_findings_scan_id"), table_name="findings")
    op.drop_index(op.f("ix_findings_category"), table_name="findings")
    op.drop_table("findings")

    op.execute(
        """
        DO $$
        DECLARE r RECORD;
        BEGIN
          FOR r IN (
            SELECT con.conname
            FROM pg_constraint con
            JOIN pg_class rel ON rel.oid = con.conrelid
            WHERE rel.relname = 'scans'
              AND con.contype = 'c'
              AND pg_get_constraintdef(con.oid) LIKE '%risk_classification%'
          ) LOOP
            EXECUTE format('ALTER TABLE scans DROP CONSTRAINT %I', r.conname);
          END LOOP;
        END $$;
        """
    )
    op.create_check_constraint(
        "risk_classification",
        "scans",
        "risk_classification IN ('safe', 'suspicious', 'malicious', 'inconclusive')",
    )

    op.drop_index(op.f("ix_scans_created_at"), table_name="scans")
    op.drop_column("scans", "http_status_code")
    op.drop_column("scans", "page_title")
