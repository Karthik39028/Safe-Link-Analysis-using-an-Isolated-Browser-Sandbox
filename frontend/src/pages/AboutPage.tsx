import { Lock, Server, ShieldAlert, ShieldCheck } from "lucide-react";

export function AboutPage() {
  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          About SafeScope
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Safe Link Analysis Using an Isolated Browser Sandbox.
        </p>
      </div>

      <section className="grid gap-4 sm:grid-cols-2">
        <InfoCard
          icon={ShieldCheck}
          title="Disposable Browser Sandbox"
          body="Every submitted URL opens inside a fresh, non-root Playwright Chromium Docker container with read-only root filesystem, dropped Linux capabilities, no-new-privileges, CPU/memory/PID caps, and automatic removal after analysis."
        />
        <InfoCard
          icon={Lock}
          title="Network-Layer Egress Control"
          body="Sandbox containers attach strictly to an internal Docker network with no direct internet route. All HTTP/HTTPS traffic passes through a hardened egress proxy that validates DNS once, pins resolved IPs, and blocks loopback, private, link-local, metadata, and alternative IP encodings."
        />
        <InfoCard
          icon={Server}
          title="Transparent Evidence & Scoring"
          body="SafeScope combines URL intelligence, DNS/TLS inspection, sandbox telemetry, phishing heuristics, and optional local blocklist checks into a 0–100 explainable risk score. Missing or unavailable checks never count as proof of safety."
        />
        <InfoCard
          icon={ShieldAlert}
          title="Honest Limitations"
          body="Automated analysis cannot detect every zero-day or cloaked threat. Evasive sites that require human interaction, CAPTCHAs, or authentication are not bypassed, and SafeScope never submits passwords or executes downloaded payloads."
        />
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-base font-semibold text-slate-900">
          Analysis Pipeline
        </h2>
        <ol className="mt-3 list-decimal space-y-1.5 pl-5 text-sm text-slate-700">
          <li>URL validation, normalization, and pre-flight SSRF policy check in FastAPI.</li>
          <li>Asynchronous queueing through Redis and Celery into PostgreSQL-backed scan jobs.</li>
          <li>DNS (A, AAAA, CNAME) and IP-pinned TLS certificate inspection.</li>
          <li>Ephemeral Playwright/Chromium execution inside an isolated container via the egress proxy.</li>
          <li>Phishing, brand-impersonation, redirect, network, and download metadata analysis.</li>
          <li>Rule-based explainable scoring (0–19 Low, 20–39 Moderate, 40–69 High, 70–100 Critical, or Inconclusive when evidence coverage is below 50%).</li>
        </ol>
      </section>
    </div>
  );
}

function InfoCard({
  icon: Icon,
  title,
  body,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  body: string;
}) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5">
      <div className="flex items-center gap-2 text-navy-900">
        <Icon className="h-5 w-5 text-accent" />
        <h2 className="text-base font-semibold">{title}</h2>
      </div>
      <p className="mt-2 text-sm text-slate-600">{body}</p>
    </div>
  );
}
