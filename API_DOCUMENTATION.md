# SafeScope API Documentation

**Base Prefix:** `/api/v1` (configurable via `API_V1_PREFIX`)
**Interactive Docs:** `/docs` (Swagger UI), `/redoc` (ReDoc), `/api/v1/openapi.json`

All error responses use the standard normalized envelope:

```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": []
  }
}
```

---

## Endpoints

| Method | Path | Status | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | `200` | Liveness check for the FastAPI API process only (no external dependency claims) |
| `GET` | `/api/v1/health/ready` | `200` / `503` | Live readiness check against PostgreSQL (`SELECT 1`) and Redis (`PING`) |
| `POST` | `/api/v1/scans` | `202` | Validate URL syntax/scheme, persist `Scan`, and enqueue Celery job |
| `GET` | `/api/v1/scans` | `200` | Paginated scan history (`page`, `page_size`, `search`, `status`, `risk_classification`) |
| `GET` | `/api/v1/scans/{scan_id}` | `200` / `404` | Full investigation result (`findings`, `evidence_records`, `redirect_hops`, `network_requests`, `downloads`) |
| `GET` | `/api/v1/scans/{scan_id}/status` | `200` / `404` | Lightweight polling endpoint for live scan progress |
| `GET` | `/api/v1/scans/{scan_id}/evidence` | `200` / `404` | Provenance-tracked evidence records (`source_module`, `collection_status` filters) |
| `GET` | `/api/v1/dashboard/stats` | `200` | Aggregated counts, risk distribution buckets, and recent scans |

---

## Risk Categories

| Score | Classification | Condition |
| --- | --- | --- |
| `0–19` | `low` | Only when `evidence_coverage >= 0.5`; otherwise `inconclusive` |
| `20–39` | `moderate` | Moderate risk indicators observed |
| `40–69` | `high` | Significant risk indicators or blocked SSRF targets |
| `70–100` | `critical` | Multiple severe indicators or credential/threat-intel matches |

---

## Example Scan Submission

```bash
curl -X POST http://127.0.0.1:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```
