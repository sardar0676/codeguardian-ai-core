export type Finding = { file: string; line: number; title: string; severity: string };
export type Patch = { id: number; finding_index: number; file: string; line: number; original: string; replacement: string; origin: string; status: string; working: string | null;
  verification: null | { passed: boolean; reason?: string; resolved: Finding[]; remaining: Finding[]; introduced: Finding[]; severity_before: Record<string, number>; severity_after: Record<string, number>; score_before: number; score_after: number } };
export const actionsFor = (status: string): string[] =>
  ({ pending: ["accept", "reject"], accepted: ["apply", "reject"], applied: ["verify"], verification_failed: ["verify"] } as Record<string, string[]>)[status] ?? [];

const BASE = (import.meta as any).env?.VITE_API_URL ?? "http://127.0.0.1:8000";
export async function patchApi<T>(path: string, body?: object): Promise<T> {
  const res = await fetch(`${BASE}/api/v1${path}`, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : undefined)
    .catch(() => { throw new Error("Cannot reach the backend."); });
  const data: any = await res.json().catch(() => null);
  if (!res.ok || data === null) throw new Error(typeof data?.detail === "string" ? data.detail : `Request failed (${res.status})`);
  return data;
}
