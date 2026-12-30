import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { actionsFor, patchApi, type Finding, type Patch } from "./patch";

const Code = ({ title, code }: { title: string; code: string }) => <div className="min-w-0"><h3 className="text-sm text-slate-400">{title}</h3>
  <pre className="max-h-80 overflow-auto rounded bg-black/40 p-3 text-sm">{code}</pre></div>;
const List = ({ title, items, tone }: { title: string; items: Finding[]; tone: string }) => <div><h3 className={tone}>{title} ({items.length})</h3>
  <ul className="text-sm">{items.map((f, i) => <li key={i}>[{f.severity}] {f.title} — {f.file}:{f.line}</li>)}</ul></div>;

export function PatchReview({ id, index, ai }: { id: string; index: string; ai?: string }) {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["patches", id], queryFn: () => patchApi<Patch[]>(`/scans/${id}/patches`) });
  const m = useMutation({ mutationFn: ([path, body]: [string, object]) => patchApi<Patch>(path, body), onSettled: () => client.invalidateQueries({ queryKey: ["patches", id] }) });
  const p = q.data?.find(x => x.finding_index === Number(index));
  const v = p?.verification;
  const create = (replacement: string | null) => m.mutate([`/scans/${id}/findings/${index}/patch`, { replacement }]);
  const act = (a: string) => {
    if ((a === "accept" || a === "apply") && !window.confirm(`${a} this patch? Your original file is not modified.`)) return;
    m.mutate([`/patches/${p!.id}/${a}`, {}]);
  };
  const replaceable = !p || p.status === "pending" || p.status === "rejected" || p.status === "verification_failed";
  return <section className="card space-y-3">
    <h2 className="font-semibold">Patch review {p && <span className="rounded bg-slate-700 px-2 text-xs uppercase">{p.status.replace("_", " ")}</span>}</h2>
    {(q.error || m.error) && <p role="alert" className="text-red-400">{(m.error ?? q.error)!.message}</p>}
    {(q.isPending || m.isPending) && <p className="animate-pulse text-slate-400">Working…</p>}
    {replaceable && <div className="flex flex-wrap gap-2">
      <button className="btn" disabled={m.isPending} onClick={() => create(null)}>Propose rule fix</button>
      {ai && <button className="btn" disabled={m.isPending} onClick={() => create(ai)}>Propose AI fix</button>}
    </div>}
    {p && <>
      <div className="grid gap-3 lg:grid-cols-2"><Code title={`Original ${p.file}:${p.line}`} code={p.original.trim()} />
        <Code title={p.origin === "rule" ? "Rule-based replacement" : "AI suggestion (unverified)"} code={p.replacement} /></div>
      <div className="flex gap-2">{actionsFor(p.status).map(a => <button key={a} className="btn capitalize" disabled={m.isPending} onClick={() => act(a)}>{a === "apply" || a === "verify" ? a : `${a} fix`}</button>)}</div>
      {p.working && <details><summary>Patched working copy</summary><Code title={p.file} code={p.working} /></details>}
      {v && <div className="space-y-2">
        <p className={v.passed ? "text-green-400" : "text-red-400"}>Static verification {v.passed ? "passed" : "failed"}. Runtime verification: unavailable.</p>
        <p>{v.reason}</p>
        <p className="text-sm">Score {v.score_before} → {v.score_after}. {["critical", "high", "medium", "low"].map(s => `${s} ${v.severity_before[s] ?? 0} → ${v.severity_after[s] ?? 0}`).join(", ")}</p>
        <List title="Resolved" items={v.resolved} tone="text-green-400" />
        <List title="Remaining" items={v.remaining} tone="text-amber-400" />
        <List title="Newly introduced" items={v.introduced} tone="text-red-400" />
        <p className="text-sm text-slate-400">A passed check does not mean the code works or the project is secure.</p>
      </div>}
    </>}
  </section>;
}
