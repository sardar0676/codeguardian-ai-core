import { PatchReview } from "./PatchReview";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { explainFinding } from "./api";

const Code = ({ title, code }: { title: string; code: string }) => <div className="min-w-0"><h3 className="mb-1 text-sm text-slate-400">{title}</h3>
  <pre className="overflow-x-auto rounded bg-black/40 p-3 text-sm"><code>{code}</code></pre></div>;

export function Explain({ id, index }: { id: string; index: string }) {
  const [useAi, setUseAi] = useState(false);
  const q = useQuery({ queryKey: ["explain", id, index, useAi], queryFn: () => explainFinding(id, index, useAi) });
  if (q.error) return <p role="alert" className="text-red-400">{q.error.message} <button className="btn text-white" onClick={() => q.refetch()}>Retry</button></p>;
  if (!q.data) return <p className="animate-pulse text-slate-400">Loading explanation…</p>;
  const e = q.data;
  return <div className="space-y-3">
    {[["What it means", e.meaning], ["Why it is dangerous", e.danger], ["Potential impact", e.impact], ["Secure practice", e.practice]].map(([h, t]) =>
      <section key={h}><h2 className="font-semibold">{h}</h2><p>{t}</p></section>)}
    <p className="text-amber-400 text-sm">Suggestion only, not a verified fix. Your files are not changed. Review and test before use.</p>
    <div className="grid gap-3 lg:grid-cols-2">
      <Code title={`Original (${e.location})`} code={e.original} />
      {e.suggestion && <Code title={e.kind === "line" ? "Suggested replacement (check imports and behavior)" : "Secure pattern example (adapt it)"} code={e.suggestion} />}
    </div>
    {e.ai && <><h2 className="font-semibold">AI suggestion (unverified)</h2><p className="whitespace-pre-wrap">{e.ai.explanation}</p><Code title="AI-suggested code" code={e.ai.suggested_code} /></>}
    {e.ai_error && <p className="text-sm text-amber-400">{e.ai_error}</p>}
    <PatchReview id={id} index={index} ai={e.ai?.suggested_code} />
    <button className="btn" disabled={useAi && q.isFetching} onClick={() => useAi ? q.refetch() : setUseAi(true)}>Ask AI (sends this redacted line)</button>
  </div>;
}
