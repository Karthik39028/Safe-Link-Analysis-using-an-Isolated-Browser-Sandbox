export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatPercent(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined) return "—";
  return `${Math.round(ratio * 100)}%`;
}

export function validateHttpUrl(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return "Please enter a URL to analyze.";
  if (trimmed.length > 2048) return "URL exceeds the 2,048-character limit.";
  if (/\s/.test(trimmed)) return "URL must not contain whitespace.";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "Only http:// and https:// URLs are supported.";
    }
    if (!parsed.hostname) {
      return "URL must contain a valid hostname.";
    }
    return null;
  } catch {
    return "Please enter a valid absolute URL (e.g., https://example.com).";
  }
}

export function isTerminalStatus(status: string): boolean {
  return (
    status === "completed" ||
    status === "blocked" ||
    status === "failed" ||
    status === "timed_out"
  );
}
