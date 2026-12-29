import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { createScan, getScan, listScans } from "./api";
import { fileError, SEVERITIES, totals, type Summary } from "./lib";

const color: Record<string, string> = { critical: "bg-red-600", high: "bg-orange-500", medium: "bg-amber-500", low: "bg-cyan-600" };
const Badge = ({ s }: { s: string }) => <span className={`rounded px-2 py-0.5 text-xs uppercase ${color[s] ?? "bg-slate-600"}`}>{s}</span>;
const Stat = ({ label, value }: { label: string; value: number | string }) => <div className="card"><p className="text-sm text-slate-400">{label}</p><p className="text-3xl font-bold">{value}</p></div>;
const State = ({ error, retry }: { error: Error | null; retry: () => void }) => error
  ? <div className="card text-red-400" role="alert">{error.message} <button className="btn ml-3 text-white" onClick={retry}>Retry</button></div>
  : <p className="animate-pulse text-slate-400">Loading…</p>;

function ScanTable({ scans }: { scans: Summary[] }) {
  if (!scans.length) return <p className="card">No scans yet. <Link className="text-cyan-400 underline" to="/new">Start one</Link>.</p>;
  return <div className="card overflow-x-auto"><table className="w-full text-left text-sm">
    <thead className="text-slate-400"><tr><th className="p-2">ID</th><th>File</th><th>Score</th><th>Findings</th><th>Date (UTC)</th></tr></thead>
    <tbody>{scans.map(s => <tr key={s.id} className="border-t border-slate-800">
      <td className="p-2"><Link className="text-cyan-400 underline" to={`/scans/${s.id}`}>#{s.id}</Link></td>
      <td>{s.name}</td><td>{s.score}</td><td>{Object.values(s.counts).reduce((a, b) => a + b, 0)}</td><td>{s.created}</td></tr>)}</tbody>
  </table></div>;
}

export function Dashboard() {
  const q = useQuery({ queryKey: ["scans"], queryFn: listScans });
  if (!q.data) return <State error={q.error} retry={q.refetch} />;
  const t = totals(q.data), all = Object.values(t).reduce((a, b) => a + b, 0);
  return <div className="space-y-4">
    <h1 className="text-2xl font-bold">Security overview</h1>
    <div className="grid gap-3 sm:grid-cols-3">
      <Stat label="Total scans" value={q.data.length} /><Stat label="Total findings" value={all} /><Stat label="Latest score" value={q.data[0]?.score ?? "–"} />
    </div>
    <div className="card space-y-2"><h2 className="font-semibold">Severity distribution (all scans)</h2>
      {SEVERITIES.map(s => <div key={s} className="flex items-center gap-3 text-sm"><span className="w-16 capitalize">{s}</span>
        <div className="h-3 flex-1 rounded bg-slate-800"><div className={`h-3 rounded ${color[s]}`} style={{ width: `${all ? (t[s] / all) * 100 : 0}%` }} /></div>
        <span className="w-8 text-right">{t[s]}</span></div>)}
    </div>
    <h2 className="font-semibold">Recent scans</h2><ScanTable scans={q.data.slice(0, 5)} />
  </div>;
}

export function History() {
  const q = useQuery({ queryKey: ["scans"], queryFn: listScans });
  return q.data ? <div className="space-y-4"><h1 className="text-2xl font-bold">Scan history</h1><ScanTable scans={q.data} /></div> : <State error={q.error} retry={q.refetch} />;
}

export function NewScan() {
  const [file, setFile] = useState<File | null>(null);
  const go = useNavigate(), client = useQueryClient();
  const m = useMutation({ mutationFn: createScan, onSuccess: s => { client.invalidateQueries({ queryKey: ["scans"] }); go(`/scans/${s.id}`); } });
  const invalid = file && fileError(file.name, file.size);
  return <div className="card max-w-xl space-y-4">
    <h1 className="text-2xl font-bold">New scan</h1>
    <label className="block rounded-lg border border-dashed border-slate-600 p-6">Python file or ZIP (max 5 MB)
      <input className="mt-2 block w-full text-sm" type="file" accept=".py,.zip" onChange={e => { setFile(e.target.files?.[0] ?? null); m.reset(); }} /></label>
    {(invalid || m.error) && <p role="alert" className="text-red-400">{invalid || m.error?.message}</p>}
    <button className="btn" disabled={!file || !!invalid || m.isPending} onClick={() => file && m.mutate(file)}>{m.isPending ? "Scanning…" : "Start scan"}</button>
  </div>;
}

export function Results() {
  const { id = "", n } = useParams();
  const [filter, setFilter] = useState("");
  const q = useQuery({ queryKey: ["scan", id], queryFn: () => getScan(id) });
  if (!q.data) return <State error={q.error} retry={q.refetch} />;
  const { findings, score, files, warnings } = q.data;
  if (n !== undefined) {
    const f = findings[Number(n)];
    if (!f) return <p className="card">Finding not found. <Link className="underline" to={`/scans/${id}`}>Back</Link></p>;
    return <div className="card space-y-3">
      <Link className="text-cyan-400 underline" to={`/scans/${id}`}>← Scan #{id}</Link>
      <h1 className="text-xl font-bold">{f.title} <Badge s={f.severity} /></h1>
      <p className="break-all text-slate-400">{f.file}:{f.line} · {f.cwe} · {f.source} {f.rule}</p>
      <pre className="overflow-x-auto rounded bg-black/40 p-3 text-sm"><code>{f.line} | {f.evidence}</code></pre>
      <h2 className="font-semibold">Recommendation</h2><p>{f.recommendation}</p>
    </div>;
  }
  return <div className="space-y-4">
    <h1 className="text-2xl font-bold">Scan #{id}</h1>
    <div className="grid gap-3 sm:grid-cols-3"><Stat label="Security score" value={score} /><Stat label="Findings" value={findings.length} /><Stat label="Files" value={files} /></div>
    {warnings.map(w => <p key={w} className="text-sm text-amber-400">{w}</p>)}
    <select className="card py-2" aria-label="Severity filter" value={filter} onChange={e => setFilter(e.target.value)}>
      <option value="">All severities</option>{SEVERITIES.map(s => <option key={s}>{s}</option>)}</select>
    {findings.map((f, i) => (!filter || f.severity === filter) && <Link key={i} to={`/scans/${id}/findings/${i}`} className="card block hover:border-indigo-500">
      <Badge s={f.severity} /> <b>{f.title}</b><p className="break-all text-sm text-slate-400">{f.file}:{f.line} — {f.recommendation}</p></Link>)}
    {!findings.length && <p className="card">No findings. This does not guarantee the code is secure.</p>}
  </div>;
}
