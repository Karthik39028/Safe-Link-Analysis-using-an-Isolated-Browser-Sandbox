# SafeScope Database Design

**Status:** Implemented (Stages 1B–4) — Alembic head revision `0002_findings_risk_categories`, verified with full upgrade/downgrade roundtrip on live PostgreSQL 16 (`postgres:16-alpine`).

---

## 1. Driver & ORM Stack

- **Database:** PostgreSQL 16 (`postgres:16-alpine` in `docker-compose.yml` and `docker-compose.prod.yml`)
- **ORM:** SQLAlchemy 2.x (`sqlalchemy>=2.0.36,<3.0.0`)
- **Driver:** `psycopg` v3 (`psycopg[binary]>=3.2.0,<4.0.0`) via `postgresql+psycopg://`
  - *Rationale:* Single driver compatible with FastAPI, synchronous Celery workers, and Alembic on both Windows Python 3.12 and Linux containers.
- **Migrations:** Alembic (`alembic>=1.14.0,<2.0.0`) reading `DATABASE_URL` dynamically from `app.core.config.get_settings()` (zero hardcoded credentials in `alembic.ini`).

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    SCANS ||--o{ FINDINGS : "identifies"
    SCANS ||--o{ EVIDENCE_RECORDS : "has"
    SCANS ||--o{ REDIRECT_HOPS : "tracks"
    SCANS ||--o{ NETWORK_REQUESTS : "observes"
    SCANS ||--o{ DOWNLOAD_ARTIFACTS : "quarantines"

    SCANS {
        uuid id PK
        text submitted_url
        text normalized_url
        text final_url
        varchar domain
        varchar page_title
        int http_status_code
        varchar status
        varchar celery_task_id
        int risk_score
        varchar risk_classification
        float evidence_coverage
        jsonb risk_summary
        text error_message
        timestamptz started_at
        timestamptz completed_at
        timestamptz created_at
        timestamptz updated_at
    }

    FINDINGS {
        uuid id PK
        uuid scan_id FK
        varchar name
        varchar category
        varchar severity
        varchar confidence
        int score_impact
        text explanation
        jsonb supporting_evidence
        text recommended_action
        timestamptz created_at
    }

    EVIDENCE_RECORDS {
        uuid id PK
        uuid scan_id FK
        varchar source_module
        varchar evidence_type
        varchar collection_status
        timestamptz collected_at
        jsonb payload
        text error_reason
    }

    REDIRECT_HOPS {
        uuid id PK
        uuid scan_id FK
        int hop_index
        text from_url
        text to_url
        int status_code
        varchar resolved_ip
        boolean blocked
        timestamptz created_at
    }

    NETWORK_REQUESTS {
        uuid id PK
        uuid scan_id FK
        varchar method
        text url
        varchar domain
        varchar resource_type
        int status_code
        boolean is_external
        boolean blocked
        timestamptz created_at
    }

    DOWNLOAD_ARTIFACTS {
        uuid id PK
        uuid scan_id FK
        varchar filename
        varchar mime_type
        bigint size_bytes
        varchar sha256
        boolean quarantined
        text blocked_reason
        timestamptz created_at
    }
```

---

## 3. Tables & Design Notes

| Table | Purpose | Key Constraints & Indexes |
| --- | --- | --- |
| `scans` | Primary URL analysis job, HTTP status/title, lifecycle status, risk score/classification, coverage ratio, and timestamps | PK `id`; Check `risk_score` in `0..100` (or `NULL`); Check `evidence_coverage` in `0.0..1.0` (or `NULL`); Check `risk_classification` in (`low`, `moderate`, `high`, `critical`, `inconclusive`); Indexed: `domain`, `status`, `celery_task_id`, `risk_classification`, `created_at` (`ix_scans_created_at`) |
| `findings` | Explainable rule-based threat findings emitted by the risk assessment engine | PK `id`; FK `scan_id` → `scans.id` (`ON DELETE CASCADE`); Check `score_impact >= 0`; Indexed: `scan_id`, `category`, `severity` |
| `evidence_records` | Immutable provenance-tracked signals supporting the **missing evidence != safety** invariant | PK `id`; FK `scan_id` → `scans.id` (`ON DELETE CASCADE`); Indexed: `scan_id`, `source_module`, `collection_status`; `payload` is `JSONB` on PostgreSQL (`JSON` on SQLite tests) |
| `redirect_hops` | Ordered HTTP redirect chain captured during inspection with resolved IP and block state | PK `id`; FK `scan_id` (`CASCADE`); Unique `(scan_id, hop_index)`; Check `hop_index >= 0` |
| `network_requests` | Outbound requests observed inside the isolated browser sandbox | PK `id`; FK `scan_id` (`CASCADE`); Indexed: `scan_id`, `domain` |
| `download_artifacts` | Non-executable quarantined download metadata (never stores raw payloads or executes files) | PK `id`; FK `scan_id` (`CASCADE`); Check `size_bytes >= 0`; Indexed: `scan_id`, `sha256` |

### Risk Categories & Enums
- **ScanStatus:** `queued`, `validating`, `analyzing_static`, `sandboxing`, `correlating`, `completed`, `blocked`, `failed`, `timed_out`
- **RiskClassification:** `low` (`0–19`, requires `evidence_coverage >= 0.5`), `moderate` (`20–39`), `high` (`40–69`), `critical` (`70–100`), `inconclusive` (score `< 20` when `evidence_coverage < 0.5`)
- **FindingSeverity:** `low`, `moderate`, `high`, `critical`
- **FindingConfidence:** `low`, `medium`, `high`
- **EvidenceCollectionStatus:** `collected`, `unavailable`, `failed`, `blocked`, `not_applicable`
- **Portable JSON & Enums:** Stored as `VARCHAR` (`native_enum=False`, `validate_strings=True`) and `JSON().with_variant(JSONB(), "postgresql")`.

---

## 4. Migration History & Workflow

| Revision | Summary |
| --- | --- |
| `0001_initial_safescope_schema` | Baseline tables: `scans`, `evidence_records`, `redirect_hops`, `network_requests`, `download_artifacts` |
| `0002_findings_risk_categories` | Adds `findings` table, `scans.page_title`, `scans.http_status_code`, `ix_scans_created_at`, and updated `risk_classification` check constraint (`low`/`moderate`/`high`/`critical`/`inconclusive`). Revision ID kept under PostgreSQL `alembic_version.version_num` `VARCHAR(32)` limit. |

**Verified roundtrip on live PostgreSQL 16:** `0001` → `0002` (`exit 0`) → `0001` (`exit 0`) → `0002` (`exit 0`, head).

```powershell
# Apply latest migrations (from D:\Hackathon)
D:\Hackathon\.venv\Scripts\python.exe -m alembic -c backend/alembic.ini upgrade head

# Check current revision
D:\Hackathon\.venv\Scripts\python.exe -m alembic -c backend/alembic.ini current

# Roll back one migration (dev only)
D:\Hackathon\.venv\Scripts\python.exe -m alembic -c backend/alembic.ini downgrade -1
```

---

## 5. Persistence & Security Notes

- Named Docker volumes (`safescope_pgdata`, `safescope_redisdata`) ensure durability across container restarts (verified empirically via `docker compose restart postgres`).
- Dev Compose binds PostgreSQL/Redis strictly to `127.0.0.1` (`5432` and `6379`). Production Compose (`docker-compose.prod.yml`) places both on `backend_internal` (`internal: true`) with zero host-published ports.
- `Settings` rejects `CHANGE_ME_LOCAL_DEV_ONLY` when `APP_ENV=production`.
- Database URLs are Pydantic `SecretStr` and never exposed in API responses or logs.
- Configurable retention window is exposed via `EVIDENCE_RETENTION_DAYS`.
