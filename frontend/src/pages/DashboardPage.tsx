import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, AlertTriangle, ArrowRight, ShieldAlert, ShieldCheck } from "lucide-react";
import { extractApiError } from "../api/client";
import { fetchDashboardStats } from "../api/scans";
import type { DashboardStats } from "../types/scan";
import { formatDateTime } from "../utils/format";
import { RiskBadge, StatusBadge } from "../components/Badges";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateViews";

const BUCKET_COLORS: Record<string, string> = {
  Low: "#10B981",
  Moderate: "#F59E0B",
  High: "#F97316",
  Critical: "#EF4444",
  Inconclusive: "#64748B",
};

export function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchDashboardStats();
      setStats(data);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState message="Loading dashboard metrics..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!stats) return null;

  const suspiciousTotal = stats.moderate_risk_scans + stats.inconclusive_scans;
  const highRiskTotal = stats.high_risk_scans + stats.critical_risk_scans;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Security Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Live scan metrics and risk distribution backed by PostgreSQL inspection records.
          </p>
        </div>
        <Link
          to="/scan"
          className="inline-flex items-center justify-center gap-2 rounded-lg bg-accent px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-accent-dark hover:text-white"
        >
          Analyze New URL
          <ArrowRight className="h-4 w-4" />
        </Link>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Total Scans"
          value={stats.total_scans}
          hint={`${stats.active_scans} active · ${stats.failed_or_blocked_scans} blocked/failed`}
          icon={Activity}
          tone="navy"
        />
        <MetricCard
          label="Low Risk"
          value={stats.low_risk_scans}
          hint="0–19 score with >=50% evidence"
          icon={ShieldCheck}
          tone="green"
        />
        <MetricCard
          label="Suspicious / Inconclusive"
          value={suspiciousTotal}
          hint={`${stats.moderate_risk_scans} moderate · ${stats.inconclusive_scans} inconclusive`}
          icon={AlertTriangle}
          tone="amber"
        />
        <MetricCard
          label="High / Critical Risk"
          value={highRiskTotal}
          hint={`${stats.high_risk_scans} high · ${stats.critical_risk_scans} critical`}
          icon={ShieldAlert}
          tone="red"
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        <section className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-2">
          <h2 className="text-base font-semibold text-slate-900">
            Risk Distribution
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Breakdown across all classified scans.
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.risk_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="category" tick={{ fontSize: 12 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                <Tooltip />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {stats.risk_distribution.map((bucket) => (
                    <Cell
                      key={bucket.category}
                      fill={BUCKET_COLORS[bucket.category] ?? "#64748B"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Recent Activity
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Most recent URL submissions.
              </p>
            </div>
            <Link
              to="/history"
              className="text-xs font-semibold text-accent-dark hover:underline"
            >
              View all
            </Link>
          </div>

          {stats.recent_scans.length === 0 ? (
            <div className="mt-4">
              <EmptyState
                title="No scans yet"
                description="Submit a URL in the scanner to run an isolated browser inspection and populate this dashboard."
                action={
                  <Link
                    to="/scan"
                    className="rounded-lg bg-navy-900 px-4 py-2 text-xs font-semibold text-white hover:bg-navy-800"
                  >
                    Open URL Scanner
                  </Link>
                }
              />
            </div>
          ) : (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500">
                    <th className="pb-2 pr-3">Target</th>
                    <th className="pb-2 pr-3">Status</th>
                    <th className="pb-2 pr-3">Risk</th>
                    <th className="pb-2">Submitted</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {stats.recent_scans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-50">
                      <td className="max-w-xs truncate py-3 pr-3">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="font-medium text-navy-900 hover:text-accent-dark hover:underline"
                          title={scan.submitted_url}
                        >
                          {scan.domain || scan.submitted_url}
                        </Link>
                      </td>
                      <td className="py-3 pr-3">
                        <StatusBadge status={scan.status} />
                      </td>
                      <td className="py-3 pr-3">
                        <div className="flex items-center gap-2">
                          <RiskBadge classification={scan.risk_classification} />
                          {scan.risk_score !== null && (
                            <span className="text-xs font-semibold text-slate-600">
                              {scan.risk_score}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-3 text-xs text-slate-500">
                        {formatDateTime(scan.created_at)}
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

function MetricCard({
  label,
  value,
  hint,
  icon: Icon,
  tone,
}: {
  label: string;
  value: number;
  hint: string;
  icon: React.ComponentType<{ className?: string }>;
  tone: "navy" | "green" | "amber" | "red";
}) {
  const iconCls = {
    navy: "bg-slate-100 text-navy-900",
    green: "bg-emerald-50 text-emerald-600",
    amber: "bg-amber-50 text-amber-600",
    red: "bg-red-50 text-red-600",
  }[tone];

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
          {label}
        </span>
        <div className={`rounded-lg p-2 ${iconCls}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      <div className="mt-3 text-3xl font-bold text-slate-900">{value}</div>
      <p className="mt-1 text-xs text-slate-500">{hint}</p>
    </div>
  );
}
