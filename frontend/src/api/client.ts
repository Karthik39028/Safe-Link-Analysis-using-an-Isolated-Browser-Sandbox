import axios from "axios";

const baseURL =
  import.meta.env.VITE_API_BASE_URL?.trim() || "/api/v1";

export const apiClient = axios.create({
  baseURL,
  timeout: 15000,
  headers: {
    Accept: "application/json",
    "Content-Type": "application/json",
  },
});

export function extractApiError(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as
      | { error?: { message?: string } }
      | undefined;
    if (data?.error?.message) {
      return data.error.message;
    }
    if (err.code === "ECONNABORTED") {
      return "Request timed out while contacting the SafeScope API.";
    }
    if (!err.response) {
      return "Unable to reach the SafeScope backend API.";
    }
    return `Request failed with HTTP ${err.response.status}.`;
  }
  return "An unexpected error occurred.";
}
