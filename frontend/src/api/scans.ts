import { apiClient } from "./client";
import type {
  DashboardStats,
  EvidenceCollectionStatus,
  EvidenceRecord,
  RiskClassification,
  ScanCreateResponse,
  ScanDetail,
  ScanListResponse,
  ScanStatus,
  ScanStatusResponse,
} from "../types/scan";

export interface ListScansParams {
  page?: number;
  page_size?: number;
  search?: string;
  status?: ScanStatus | "";
  risk_classification?: RiskClassification | "";
}

export async function submitScan(url: string): Promise<ScanCreateResponse> {
  const { data } = await apiClient.post<ScanCreateResponse>("/scans", { url });
  return data;
}

export async function fetchScanStatus(scanId: string): Promise<ScanStatusResponse> {
  const { data } = await apiClient.get<ScanStatusResponse>(`/scans/${scanId}/status`);
  return data;
}

export async function fetchScanDetail(scanId: string): Promise<ScanDetail> {
  const { data } = await apiClient.get<ScanDetail>(`/scans/${scanId}`);
  return data;
}

export async function fetchScanEvidence(
  scanId: string,
  params?: { source_module?: string; collection_status?: EvidenceCollectionStatus | "" }
): Promise<EvidenceRecord[]> {
  const query: Record<string, string> = {};
  if (params?.source_module) query.source_module = params.source_module;
  if (params?.collection_status) query.collection_status = params.collection_status;
  const { data } = await apiClient.get<EvidenceRecord[]>(`/scans/${scanId}/evidence`, {
    params: query,
  });
  return data;
}

export async function fetchScanHistory(params: ListScansParams): Promise<ScanListResponse> {
  const query: Record<string, string | number> = {
    page: params.page ?? 1,
    page_size: params.page_size ?? 15,
  };
  if (params.search?.trim()) query.search = params.search.trim();
  if (params.status) query.status = params.status;
  if (params.risk_classification) query.risk_classification = params.risk_classification;
  const { data } = await apiClient.get<ScanListResponse>("/scans", { params: query });
  return data;
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  const { data } = await apiClient.get<DashboardStats>("/dashboard/stats");
  return data;
}
