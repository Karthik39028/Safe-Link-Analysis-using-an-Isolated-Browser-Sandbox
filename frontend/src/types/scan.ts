export type ScanStatus =
  | "queued"
  | "validating"
  | "analyzing_static"
  | "sandboxing"
  | "correlating"
  | "completed"
  | "blocked"
  | "failed"
  | "timed_out";

export type RiskClassification =
  | "low"
  | "moderate"
  | "high"
  | "critical"
  | "inconclusive";

export type FindingSeverity = "info" | "low" | "moderate" | "high" | "critical";
export type FindingConfidence = "low" | "medium" | "high";

export type EvidenceCollectionStatus =
  | "collected"
  | "unavailable"
  | "failed"
  | "blocked"
  | "not_applicable";

export interface ScanCreateResponse {
  scan_id: string;
  submitted_url: string;
  normalized_url: string;
  status: ScanStatus;
  celery_task_id: string | null;
  created_at: string;
}

export interface ScanStatusResponse {
  scan_id: string;
  status: ScanStatus;
  risk_score: number | null;
  risk_classification: RiskClassification | null;
  evidence_coverage: number | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  updated_at: string;
}

export interface FindingRecord {
  id: string;
  name: string;
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  score_impact: number;
  explanation: string;
  supporting_evidence: Record<string, unknown> | unknown[] | null;
  recommended_action: string;
  created_at: string;
}

export interface EvidenceRecord {
  id: string;
  source_module: string;
  evidence_type: string;
  collection_status: EvidenceCollectionStatus;
  collected_at: string;
  payload: Record<string, unknown> | null;
  error_reason: string | null;
}

export interface RedirectHopRecord {
  id: string;
  hop_index: number;
  from_url: string;
  to_url: string;
  status_code: number | null;
  resolved_ip: string | null;
  blocked: boolean;
  created_at: string;
}

export interface NetworkRequestRecord {
  id: string;
  method: string;
  url: string;
  domain: string | null;
  resource_type: string | null;
  status_code: number | null;
  is_external: boolean;
  blocked: boolean;
  created_at: string;
}

export interface DownloadArtifactRecord {
  id: string;
  filename: string;
  mime_type: string | null;
  size_bytes: number;
  sha256: string | null;
  quarantined: boolean;
  blocked_reason: string | null;
  created_at: string;
}

export interface ScanSummary {
  id: string;
  submitted_url: string;
  normalized_url: string | null;
  final_url: string | null;
  domain: string | null;
  page_title: string | null;
  http_status_code: number | null;
  status: ScanStatus;
  risk_score: number | null;
  risk_classification: RiskClassification | null;
  evidence_coverage: number | null;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface ScanDetail extends ScanSummary {
  celery_task_id: string | null;
  risk_summary: {
    summary?: string;
    evidence_coverage?: number;
    finding_count?: number;
    missing_checks?: string[];
    note?: string;
  } | null;
  started_at: string | null;
  updated_at: string;
  findings: FindingRecord[];
  evidence_records: EvidenceRecord[];
  redirect_hops: RedirectHopRecord[];
  network_requests: NetworkRequestRecord[];
  downloads: DownloadArtifactRecord[];
}

export interface ScanListResponse {
  items: ScanSummary[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface RiskDistributionBucket {
  category: string;
  count: number;
}

export interface DashboardStats {
  total_scans: number;
  low_risk_scans: number;
  moderate_risk_scans: number;
  high_risk_scans: number;
  critical_risk_scans: number;
  inconclusive_scans: number;
  active_scans: number;
  failed_or_blocked_scans: number;
  risk_distribution: RiskDistributionBucket[];
  recent_scans: ScanSummary[];
}

export interface ApiErrorEnvelope {
  success: false;
  error: {
    code: string;
    message: string;
    details: Array<{ field?: string | null; message: string; type?: string | null }>;
  };
}
