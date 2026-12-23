import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Search } from "lucide-react";
import { extractApiError } from "../api/client";
import { fetchScanHistory } from "../api/scans";
import type { RiskClassification, ScanListResponse, ScanStatus } from "../types/scan";
import { formatDateTime } from "../utils/format";
import { RiskBadge, StatusBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateViews";

export function HistoryPage() {
  const [data, setData] = useState<ScanListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<ScanStatus | "">("");
  const [risk, setRisk] = useState<RiskClassification | "">("");
  const [page, setPage] = useState(1);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await fetchScanHistory({
        page,
        page_size: 10,
        search,
        status,
        risk_classification: risk,
      });
      setData(resp);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [page, risk, search, status]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          Scan History
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Search and filter previous URL investigations stored in PostgreSQL.
        </p>
      </div>

      <div className="grid gap-3 rounded-xl border border-slate-200 bg-white p-4 sm:grid-cols-4">
        <div className="relative sm:col-span-2">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search by URL, domain, or title..."
            className="w-full rounded-lg border border-slate-300 py-2 pl-9 pr-3 text-sm focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30"
          />
        </div>
        <select
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ScanStatus | "");
            setPage(1);
          }}
          aria-label="Filter by status"
          className="rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-accent focus:outline-none"
        >
          <option value="">All Statuses</option>
          <option value="completed">Completed</option>
          <option value="queued">Queued</option>
          <option value="sandboxing">Sandboxing</option>
          <option value="blocked">Blocked</option>
          <option value="timed_out">Timed Out</option>
          <option value="failed">Failed</option>
        </select>
        <select
          value={risk}
          onChange={(e) => {
            setRisk(e.target.value as RiskClassification | "");
            setPage(1);
          }}
          aria-label="Filter by risk category"
          className="rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-accent focus:outline-none"
        >
          <option value="">All Risk Levels</option>
          <option value="low">Low</option>
          <option value="moderate">Moderate</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
          <option value="inconclusive">Inconclusive</option>
        </select>
      </div>

      {loading ? (
        <LoadingState message="Loading scan history..." />
      ) : error ? (
        <ErrorBanner message={error} onRetry={load} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState
          title="No matching scans"
          description="Try clearing your filters or submit a new URL to analyze."
        />
      ) : (
        <div className="rounded-xl border border-slate-200 bg-white">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <th className="px-4 py-3">URL</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Risk</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Submitted</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.items.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-50">
                    <td className="max-w-sm truncate px-4 py-3">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="font-medium text-navy-900 hover:text-accent-dark hover:underline"
                        title={scan.submitted_url}
                      >
                        {scan.submitted_url}
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={scan.status} />
                    </td>
                    <td className="px-4 py-3">
                      <RiskBadge classification={scan.risk_classification} />
                    </td>
                    <td className="px-4 py-3 font-semibold text-slate-700">
                      {scan.risk_score ?? "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
                      {formatDateTime(scan.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between border-t border-slate-200 px-4 py-3 text-xs text-slate-600">
            <span>
              Page {data.page} of {data.total_pages} ({data.total} total)
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={data.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-lg border border-slate-300 px-3 py-1.5 font-medium disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={data.page >= data.total_pages}
                onClick={() => setPage((p) => p + 1)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 font-medium disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
