import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2, Lock, SearchCode, ShieldCheck } from "lucide-react";
import { extractApiError } from "../api/client";
import { fetchScanStatus, submitScan } from "../api/scans";
import type { ScanStatusResponse } from "../types/scan";
import { isTerminalStatus, validateHttpUrl } from "../utils/format";
import { StatusBadge } from "../components/Badges";
import { ErrorBanner } from "../components/StateViews";

const STAGE_STEPS = [
  { key: "queued", label: "Queued in Redis" },
  { key: "validating", label: "URL Validation" },
  { key: "analyzing_static", label: "DNS, TLS & SSRF Checks" },
  { key: "sandboxing", label: "Isolated Browser Sandbox" },
  { key: "correlating", label: "Phishing & Risk Scoring" },
];

export function ScannerPage() {
  const navigate = useNavigate();
  const [urlInput, setUrlInput] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [scanStatus, setScanStatus] = useState<ScanStatusResponse | null>(null);

  useEffect(() => {
    if (!activeScanId) return;
    let cancelled = false;

    const poll = async () => {
      try {
        const latest = await fetchScanStatus(activeScanId);
        if (cancelled) return;
        setScanStatus(latest);
        if (isTerminalStatus(latest.status)) {
          navigate(`/scans/${activeScanId}`);
        }
      } catch (err) {
        if (!cancelled) {
          setSubmitError(extractApiError(err));
        }
      }
    };

    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 1500);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeScanId, navigate]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    const err = validateHttpUrl(urlInput);
    if (err) {
      setValidationError(err);
      return;
    }
    setValidationError(null);
    setSubmitting(true);
    try {
      const created = await submitScan(urlInput.trim());
      setActiveScanId(created.scan_id);
      setScanStatus({
        scan_id: created.scan_id,
        status: created.status,
        risk_score: null,
        risk_classification: null,
        evidence_coverage: null,
        error_message: null,
        started_at: null,
        completed_at: null,
        updated_at: created.created_at,
      });
    } catch (apiErr) {
      setSubmitError(extractApiError(apiErr));
    } finally {
      setSubmitting(false);
    }
  };

  const currentStageIndex = scanStatus
    ? STAGE_STEPS.findIndex((step) => step.key === scanStatus.status)
    : -1;

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          URL Scanner
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Submit a suspicious HTTP or HTTPS URL for safe analysis inside a disposable, egress-filtered Chromium container.
        </p>
      </div>

      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
        noValidate
      >
        <label
          htmlFor="target-url"
          className="block text-sm font-semibold text-slate-900"
        >
          Target URL
        </label>
        <div className="mt-2 flex flex-col gap-3 sm:flex-row">
          <input
            id="target-url"
            type="url"
            value={urlInput}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (validationError) setValidationError(null);
            }}
            placeholder="https://example.com"
            disabled={submitting || Boolean(activeScanId)}
            className="flex-1 rounded-lg border border-slate-300 px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30 disabled:bg-slate-100"
          />
          <button
            type="submit"
            disabled={submitting || Boolean(activeScanId)}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-navy-900 px-5 py-2.5 text-sm font-semibold text-white hover:bg-navy-800 disabled:opacity-60"
          >
            {submitting || activeScanId ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <SearchCode className="h-4 w-4 text-accent" />
            )}
            {submitting ? "Submitting..." : activeScanId ? "Scanning..." : "Scan URL"}
          </button>
        </div>

        {validationError && (
          <p role="alert" className="mt-2 text-xs font-medium text-red-600">
            {validationError}
          </p>
        )}

        <div className="mt-4 flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <ShieldCheck className="h-3.5 w-3.5 text-accent" />
            Disposable non-root browser container
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5 text-accent" />
            Private, loopback &amp; metadata IPs blocked
          </span>
        </div>
      </form>

      {submitError && <ErrorBanner message={submitError} />}

      {activeScanId && scanStatus && (
        <section className="rounded-xl border border-slate-200 bg-white p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Scan in Progress
              </h2>
              <p className="mt-0.5 font-mono text-xs text-slate-500">
                Scan ID: {activeScanId}
              </p>
            </div>
            <StatusBadge status={scanStatus.status} />
          </div>

          <ol className="mt-5 grid gap-2 sm:grid-cols-5">
            {STAGE_STEPS.map((step, idx) => {
              const done = currentStageIndex > idx;
              const current = currentStageIndex === idx;
              return (
                <li
                  key={step.key}
                  className={`rounded-lg border px-3 py-2 text-xs font-medium ${
                    done
                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                      : current
                        ? "border-accent bg-navy-900 text-white"
                        : "border-slate-200 bg-slate-50 text-slate-500"
                  }`}
                >
                  {idx + 1}. {step.label}
                </li>
              );
            })}
          </ol>
        </section>
      )}
    </div>
  );
}
