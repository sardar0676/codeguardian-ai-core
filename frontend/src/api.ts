import { isExplanation, isScan, isSummaries } from "./lib";
const BASE = import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000";

async function request<T>(path: string, valid: (x: unknown) => x is T, init?: RequestInit): Promise<T> {
  let res: Response;
  try { res = await fetch(`${BASE}/api/v1${path}`, init); }
  catch { throw new Error("Cannot reach the backend. Is it running?"); }
  const body: any = await res.json().catch(() => null);
  if (!res.ok) throw new Error(typeof body?.detail === "string" ? body.detail : `Request failed (${res.status})`);
  if (!valid(body)) throw new Error("Invalid response from the backend.");
  return body;
}
export const listScans = () => request("/scans", isSummaries);
export const getScan = (id: string) => request(`/scans/${encodeURIComponent(id)}`, isScan);
export function createScan(file: File) {
  const data = new FormData();
  data.append("file", file);
  return request("/scans", isScan, { method: "POST", body: data });
}
export const explainFinding = (id: string, index: string, useAi: boolean) =>
  request(`/scans/${encodeURIComponent(id)}/findings/${encodeURIComponent(index)}/explain`, isExplanation,
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ use_ai: useAi }) });
