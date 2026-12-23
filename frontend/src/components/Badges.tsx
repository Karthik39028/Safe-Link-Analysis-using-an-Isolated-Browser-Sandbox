import type { RiskClassification, ScanStatus, EvidenceCollectionStatus, FindingSeverity } from "../types/scan";

const RISK_STYLES: Record<RiskClassification, { label: string; cls: string }> = {
  low: { label: "Low", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  moderate: { label: "Moderate", cls: "bg-amber-50 text-amber-700 border-amber-200" },
  high: { label: "High", cls: "bg-orange-50 text-orange-700 border-orange-200" },
  critical: { label: "Critical", cls: "bg-red-50 text-red-700 border-red-200" },
  inconclusive: { label: "Inconclusive", cls: "bg-slate-100 text-slate-700 border-slate-300" },
};

export function RiskBadge({ classification }: { classification: RiskClassification | null }) {
  if (!classification) {
    return (
      <span className="inline-flex items-center rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-500">
        Pending
      </span>
    );
  }
  const style = RISK_STYLES[classification];
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${style.cls}`}>
      {style.label}
    </span>
  );
}

const STATUS_STYLES: Record<ScanStatus, { label: string; cls: string }> = {
  queued: { label: "Queued", cls: "bg-slate-100 text-slate-700 border-slate-200" },
  validating: { label: "Validating", cls: "bg-sky-50 text-sky-700 border-sky-200" },
  analyzing_static: { label: "Static Analysis", cls: "bg-sky-50 text-sky-700 border-sky-200" },
  sandboxing: { label: "Sandboxing", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  correlating: { label: "Scoring", cls: "bg-indigo-50 text-indigo-700 border-indigo-200" },
  completed: { label: "Completed", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  blocked: { label: "Blocked", cls: "bg-red-50 text-red-700 border-red-200" },
  failed: { label: "Failed", cls: "bg-red-50 text-red-700 border-red-200" },
  timed_out: { label: "Timed Out", cls: "bg-amber-50 text-amber-700 border-amber-200" },
};

export function StatusBadge({ status }: { status: ScanStatus }) {
  const style = STATUS_STYLES[status];
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

const EVIDENCE_STYLES: Record<EvidenceCollectionStatus, { label: string; cls: string }> = {
  collected: { label: "Collected", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  unavailable: { label: "Unavailable", cls: "bg-amber-50 text-amber-700 border-amber-200" },
  failed: { label: "Failed", cls: "bg-red-50 text-red-700 border-red-200" },
  blocked: { label: "Blocked", cls: "bg-red-50 text-red-700 border-red-200" },
  not_applicable: { label: "N/A", cls: "bg-slate-100 text-slate-600 border-slate-200" },
};

export function EvidenceStatusBadge({ status }: { status: EvidenceCollectionStatus }) {
  const style = EVIDENCE_STYLES[status];
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${style.cls}`}>
      {style.label}
    </span>
  );
}

const SEVERITY_STYLES: Record<FindingSeverity, string> = {
  info: "bg-slate-100 text-slate-700 border-slate-200",
  low: "bg-sky-50 text-sky-700 border-sky-200",
  moderate: "bg-amber-50 text-amber-700 border-amber-200",
  high: "bg-orange-50 text-orange-700 border-orange-200",
  critical: "bg-red-50 text-red-700 border-red-200",
};

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${SEVERITY_STYLES[severity]}`}>
      {severity}
    </span>
  );
}
