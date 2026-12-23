import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, FileSearch, Globe, ShieldAlert } from "lucide-react";
import { extractApiError } from "../api/client";
import { fetchScanDetail } from "../api/scans";
import type { ScanDetail } from "../types/scan";
import { formatDateTime, formatPercent } from "../utils/format";
import { RiskBadge, SeverityBadge, StatusBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateViews";

export function ResultsPage() {
  const { scanId = "" } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchScanDetail(scanId);
      setScan(data);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState message="Loading scan results..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!scan) {
    return (
      <EmptyState
        title="Scan not found"
        description="The requested scan record could not be located."
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <Link
            to="/history"
            className="inline-flex items-center gap-1 text-xs font-semibold text-slate-500 hover:text-navy-900"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Scan History
          </Link>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
            Scan Results
          </h1>
          <p className="mt-0.5 break-all font-mono text-xs text-slate-500">
            {scan.submitted_url}
          </p>
        </div>

        <Link
          to={`/scans/${scan.id}/evidence`}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-800 hover:bg-slate-50"
        >
          <FileSearch className="h-4 w-4 text-accent-dark" />
          Evidence Details ({scan.evidence_records.length})
        </Link>
      </div>

      {/* Risk Summary Card */}
      <section className="grid gap-4 rounded-xl border border-slate-200 bg-white p-6 md:grid-cols-4">
        <div>
          <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Risk Score
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-4xl font-bold text-slate-900">
              {scan.risk_score ?? "—"}
            </span>
            <span className="text-sm text-slate-400">/ 100</span>
          </div>
          <div className="mt-2">
            <RiskBadge classification={scan.risk_classification} />
          </div>
        </div>

        <div>
          <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Scan Status
          </span>
          <div className="mt-2">
            <StatusBadge status={scan.status} />
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Coverage: <strong className="text-slate-800">{formatPercent(scan.evidence_coverage)}</strong>
          </p>
        </div>

        <div className="md:col-span-2">
          <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            Assessment Summary
          </span>
          <p className="mt-2 text-sm text-slate-700">
            {scan.risk_summary?.summary || scan.error_message || "Scan has not completed yet."}
          </p>
          {scan.risk_summary?.note && (
            <p className="mt-2 text-xs text-slate-500">{scan.risk_summary.note}</p>
          )}
          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
            <span>HTTP: {scan.http_status_code ?? "—"}</span>
            <span>Title: {scan.page_title || "—"}</span>
            <span>Completed: {formatDateTime(scan.completed_at)}</span>
          </div>
        </div>
      </section>

      {/* Findings */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
          <ShieldAlert className="h-4 w-4 text-red-500" />
          Explainable Findings ({scan.findings.length})
        </h2>
        {scan.findings.length === 0 ? (
          <p className="mt-3 text-sm text-slate-500">
            No rule-based risk indicators were triggered from the collected evidence. Always check evidence coverage before assuming safety.
          </p>
        ) : (
          <div className="mt-4 space-y-3">
            {scan.findings.map((finding) => (
              <article
                key={finding.id}
                className="rounded-lg border border-slate-200 bg-slate-50 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    <h3 className="text-sm font-semibold text-slate-900">
                      {finding.name}
                    </h3>
                  </div>
                  <span className="text-xs font-semibold text-slate-600">
                    Impact: +{finding.score_impact} · Confidence: {finding.confidence}
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-700">{finding.explanation}</p>
                <p className="mt-2 text-xs text-slate-600">
                  <strong>Recommended action:</strong> {finding.recommended_action}
                </p>
              </article>
            ))}
          </div>
        )}
      </section>

      {/* Redirects & Network Summary */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-6">
          <h2 className="text-base font-semibold text-slate-900">
            Redirect Chain ({scan.redirect_hops.length})
          </h2>
          {scan.redirect_hops.length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">No redirects recorded.</p>
          ) : (
            <ol className="mt-4 space-y-2 text-xs">
              {scan.redirect_hops.map((hop) => (
                <li
                  key={hop.id}
                  className={`rounded-lg border p-3 ${
                    hop.blocked
                      ? "border-red-200 bg-red-50 text-red-900"
                      : "border-slate-200 bg-slate-50 text-slate-700"
                  }`}
                >
                  <div className="font-semibold">
                    Hop {hop.hop_index + 1} · HTTP {hop.status_code ?? "—"}
                    {hop.blocked ? " (BLOCKED)" : ""}
                  </div>
                  <div className="mt-1 break-all">From: {hop.from_url}</div>
                  <div className="break-all">To: {hop.to_url}</div>
                </li>
              ))}
            </ol>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
            <Globe className="h-4 w-4 text-accent-dark" />
            Network Activity ({scan.network_requests.length})
          </h2>
          {scan.network_requests.length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">
              No outbound requests recorded.
            </p>
          ) : (
            <div className="mt-4 max-h-72 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="pb-2 pr-2">Method</th>
                    <th className="pb-2 pr-2">Domain</th>
                    <th className="pb-2 pr-2">Type</th>
                    <th className="pb-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {scan.network_requests.map((req) => (
                    <tr key={req.id} className={req.blocked ? "bg-red-50" : ""}>
                      <td className="py-2 pr-2 font-mono">{req.method}</td>
                      <td className="max-w-[180px] truncate py-2 pr-2" title={req.url}>
                        {req.domain || req.url}
                      </td>
                      <td className="py-2 pr-2 text-slate-500">{req.resource_type || "—"}</td>
                      <td className="py-2">
                        {req.blocked ? (
                          <span className="font-semibold text-red-600">Blocked</span>
                        ) : (
                          req.status_code ?? "—"
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
