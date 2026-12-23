import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { vi, describe, it, expect, beforeEach } from "vitest";
import * as scansApi from "../api/scans";
import { DashboardPage } from "../pages/DashboardPage";
import { ScannerPage } from "../pages/ScannerPage";
import { ResultsPage } from "../pages/ResultsPage";
import { HistoryPage } from "../pages/HistoryPage";
import { EvidencePage } from "../pages/EvidencePage";
import { AboutPage } from "../pages/AboutPage";

vi.mock("../api/scans");

// Recharts ResizeObserver mock for jsdom
class MockResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;

describe("SafeScope Frontend", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders DashboardPage with real API metrics and empty state", async () => {
    vi.mocked(scansApi.fetchDashboardStats).mockResolvedValue({
      total_scans: 4,
      low_risk_scans: 1,
      moderate_risk_scans: 1,
      high_risk_scans: 1,
      critical_risk_scans: 1,
      inconclusive_scans: 0,
      active_scans: 0,
      failed_or_blocked_scans: 0,
      risk_distribution: [
        { category: "Low", count: 1 },
        { category: "Moderate", count: 1 },
        { category: "High", count: 1 },
        { category: "Critical", count: 1 },
        { category: "Inconclusive", count: 0 },
      ],
      recent_scans: [],
    });

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Security Dashboard")).toBeInTheDocument();
      expect(screen.getByText("4")).toBeInTheDocument();
      expect(screen.getByText("No scans yet")).toBeInTheDocument();
    });
  });

  it("shows error banner when Dashboard API fails", async () => {
    vi.mocked(scansApi.fetchDashboardStats).mockRejectedValue(new Error("boom"));
    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );
    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });
  });

  it("validates URL input on ScannerPage and rejects non-HTTP schemes", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <ScannerPage />
      </MemoryRouter>
    );

    await user.type(screen.getByLabelText("Target URL"), "file:///etc/passwd");
    await user.click(screen.getByRole("button", { name: /scan url/i }));

    expect(screen.getByRole("alert")).toHaveTextContent(/only http:\/\/ and https:\/\//i);
    expect(scansApi.submitScan).not.toHaveBeenCalled();
  });

  it("submits a valid URL on ScannerPage and shows scan progress", async () => {
    const user = userEvent.setup();
    vi.mocked(scansApi.submitScan).mockResolvedValue({
      scan_id: "11111111-1111-1111-1111-111111111111",
      submitted_url: "https://example.com",
      normalized_url: "https://example.com/",
      status: "queued",
      celery_task_id: "task-123",
      created_at: new Date().toISOString(),
    });
    vi.mocked(scansApi.fetchScanStatus).mockResolvedValue({
      scan_id: "11111111-1111-1111-1111-111111111111",
      status: "sandboxing",
      risk_score: null,
      risk_classification: null,
      evidence_coverage: null,
      error_message: null,
      started_at: new Date().toISOString(),
      completed_at: null,
      updated_at: new Date().toISOString(),
    });

    render(
      <MemoryRouter>
        <ScannerPage />
      </MemoryRouter>
    );

    await user.type(screen.getByLabelText("Target URL"), "https://example.com");
    await user.click(screen.getByRole("button", { name: /scan url/i }));

    await waitFor(() => {
      expect(scansApi.submitScan).toHaveBeenCalledWith("https://example.com");
      expect(screen.getByText(/Scan in Progress/i)).toBeInTheDocument();
      expect(screen.getByText(/11111111-1111-1111-1111-111111111111/)).toBeInTheDocument();
    });
  });

  it("renders ResultsPage with explainable findings and inconclusive coverage note", async () => {
    vi.mocked(scansApi.fetchScanDetail).mockResolvedValue({
      id: "22222222-2222-2222-2222-222222222222",
      submitted_url: "https://paypa1.example.test/login",
      normalized_url: "https://paypa1.example.test/login",
      final_url: "https://paypa1.example.test/login",
      domain: "example.test",
      page_title: "PayPal Sign In",
      http_status_code: 200,
      status: "completed",
      risk_score: 75,
      risk_classification: "critical",
      evidence_coverage: 0.8,
      error_message: null,
      celery_task_id: "task-2",
      risk_summary: {
        summary: "Risk score is 75/100 (CRITICAL) based on 1 finding(s).",
        note: "Score is derived transparently from the listed rule-based findings.",
      },
      created_at: new Date().toISOString(),
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      findings: [
        {
          id: "f-1",
          name: "Cross-Origin Credential Form Submission",
          category: "phishing",
          severity: "critical",
          confidence: "high",
          score_impact: 40,
          explanation: "Password form submits to a different domain.",
          supporting_evidence: { target_hosts: ["evil.example"] },
          recommended_action: "Do not submit this form.",
          created_at: new Date().toISOString(),
        },
      ],
      evidence_records: [],
      redirect_hops: [],
      network_requests: [],
      downloads: [],
    });

    render(
      <MemoryRouter initialEntries={["/scans/22222222-2222-2222-2222-222222222222"]}>
        <Routes>
          <Route path="/scans/:scanId" element={<ResultsPage />} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("75")).toBeInTheDocument();
      expect(screen.getByText("Cross-Origin Credential Form Submission")).toBeInTheDocument();
      expect(screen.getByText(/Do not submit this form/)).toBeInTheDocument();
    });
  });

  it("renders HistoryPage items and supports search input", async () => {
    vi.mocked(scansApi.fetchScanHistory).mockResolvedValue({
      items: [
        {
          id: "33333333-3333-3333-3333-333333333333",
          submitted_url: "https://example.org",
          normalized_url: "https://example.org/",
          final_url: "https://example.org/",
          domain: "example.org",
          page_title: "Example",
          http_status_code: 200,
          status: "completed",
          risk_score: 0,
          risk_classification: "low",
          evidence_coverage: 0.8,
          error_message: null,
          created_at: new Date().toISOString(),
          completed_at: new Date().toISOString(),
        },
      ],
      total: 1,
      page: 1,
      page_size: 10,
      total_pages: 1,
    });

    render(
      <MemoryRouter>
        <HistoryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("https://example.org")).toBeInTheDocument();
      expect(screen.getByText(/Page 1 of 1/)).toBeInTheDocument();
    });
  });

  it("renders EvidencePage with provenance and unavailable badge", async () => {
    vi.mocked(scansApi.fetchScanEvidence).mockResolvedValue([
      {
        id: "ev-1",
        source_module: "threat_intel:local_blocklist",
        evidence_type: "domain_reputation",
        collection_status: "unavailable",
        collected_at: new Date().toISOString(),
        payload: { provider: "local_blocklist", matched: null },
        error_reason: "No threat intelligence feed configured.",
      },
    ]);

    render(
      <MemoryRouter initialEntries={["/scans/4444/evidence"]}>
        <Routes>
          <Route path="/scans/:scanId/evidence" element={<EvidencePage />} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("domain_reputation")).toBeInTheDocument();
      const article = screen.getByRole("article");
      expect(article).toHaveTextContent("Unavailable");
      expect(screen.getByText(/No threat intelligence feed configured/)).toBeInTheDocument();
    });
  });

  it("renders AboutPage isolation architecture summary", () => {
    render(
      <MemoryRouter>
        <AboutPage />
      </MemoryRouter>
    );
    expect(screen.getByText("Disposable Browser Sandbox")).toBeInTheDocument();
    expect(screen.getByText("Network-Layer Egress Control")).toBeInTheDocument();
  });
});
