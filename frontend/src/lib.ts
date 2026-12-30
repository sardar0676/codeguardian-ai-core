export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export const MAX_UPLOAD = 5_000_000;
export type Finding = { file: string; line: number; rule: string; title: string; severity: string; cwe: string; source: string; recommendation: string; evidence: string };
export type Scan = { id: number; files: number; score: number; findings: Finding[]; warnings: string[] };
export type Summary = { id: number; name: string; created: string; score: number; files: number; counts: Record<string, number> };

export function fileError(name: string, size: number): string | null {
  if (!/\.(py|zip)$/.test(name)) return "Only .py or .zip files are accepted.";
  if (size === 0) return "File is empty.";
  return size > MAX_UPLOAD ? "File exceeds 5 MB." : null;
}
export function totals(scans: Summary[]): Record<string, number> {
  return Object.fromEntries(SEVERITIES.map(s => [s, scans.reduce((n, x) => n + (x.counts[s] ?? 0), 0)]));
}
export const isScan = (x: any): x is Scan => typeof x?.id === "number" && typeof x.score === "number" && Array.isArray(x.findings) && Array.isArray(x.warnings);
export const isSummaries = (x: any): x is Summary[] => Array.isArray(x) && x.every(s => typeof s?.id === "number" && typeof s.counts === "object");
export type Explanation = { meaning: string; danger: string; impact: string; practice: string; location: string; original: string; suggestion: string; kind: "line" | "example"; ai: { explanation: string; suggested_code: string } | null; ai_error: string | null };
export const isExplanation = (x: any): x is Explanation => ["meaning", "danger", "impact", "practice", "location", "original", "suggestion"].every(k => typeof x?.[k] === "string");
