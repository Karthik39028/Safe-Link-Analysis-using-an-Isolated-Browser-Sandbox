import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { extractApiError } from "../api/client";
import { fetchScanEvidence } from "../api/scans";
import type { EvidenceCollectionStatus, EvidenceRecord } from "../types/scan";
import { formatDateTime } from "../utils/format";
import { EvidenceStatusBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateViews";

export function EvidencePage() {
  const { scanId = "" } = useParams<{ scanId: string }>();
  const [records, setRecords] = useState<EvidenceRecord[]>([]);
  const [statusFilter, setStatusFilter] = useState<EvidenceCollectionStatus | "">("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchScanEvidence(scanId, {
        collection_status: statusFilter,
      });
      setRecords(data);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [scanId, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <Link
            to={`/scans/${scanId}`}
            className="inline-flex items-center gap-1 text-xs font-semibold text-slate-500 hover:text-navy-900"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Scan Results
          </Link>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Evidence Details
          </h1>
          <p className="mt-0.5 text-sm text-slate-600">
            Provenance-tracked observations. Unavailable or failed checks are never treated as proof of safety.
          </p>
        </div>

        <select
          value={statusFilter}
          onChange={(e) =>
            setStatusFilter(e.target.value as EvidenceCollectionStatus | "")
          }
          aria-label="Filter by collection status"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
        >
          <option value="">All Collection Statuses</option>
          <option value="collected">Collected</option>
          <option value="unavailable">Unavailable</option>
          <option value="failed">Failed</option>
          <option value="blocked">Blocked</option>
          <option value="not_applicable">Not Applicable</option>
        </select>
      </div>

      {loading ? (
        <LoadingState message="Loading evidence records..." />
      ) : error ? (
        <ErrorBanner message={error} onRetry={load} />
      ) : records.length === 0 ? (
        <EmptyState
          title="No evidence records"
          description="No provenance records matched the selected filter for this scan."
        />
      ) : (
        <div className="space-y-4">
          {records.map((rec) => (
            <article
              key={rec.id}
              className="rounded-xl border border-slate-200 bg-white p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-slate-900">
                    {rec.evidence_type}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">
                    Source: <span className="font-mono">{rec.source_module}</span> · Collected:{" "}
                    {formatDateTime(rec.collected_at)}
                  </div>
                </div>
                <EvidenceStatusBadge status={rec.collection_status} />
              </div>

              {rec.error_reason && (
                <p className="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
                  {rec.error_reason}
                </p>
              )}

              {rec.payload && (
                <pre className="mt-3 max-h-64 overflow-auto rounded-lg bg-navy-900 p-3 text-xs text-slate-100">
                  {JSON.stringify(rec.payload, null, 2)}
                </pre>
              )}
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
