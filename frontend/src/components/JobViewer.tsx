import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Square } from "lucide-react";
import { api, wsUrl } from "@/api/client";
import type { Job } from "@/api/types";
import { ErrorBox, JobStatus, Meter } from "@/components/ui";
import { fmtDate } from "@/lib/format";

const TERMINAL = new Set(["done", "error", "cancelled", "interrupted"]);
// Algunas herramientas (Photon, Sherlock…) colorean su salida aunque no sea un terminal: se quitan las secuencias ANSI.
// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-9;?]*[ -\/]*[@-~]/g;
export const stripAnsi = (s: string) => s.replace(ANSI, "");

/** Muestra un trabajo con progreso y salida en vivo (WebSocket), y permite cancelarlo. */
export default function JobViewer({ jobId, onFinished }: { jobId: string; onFinished?: (job: Job) => void }) {
  const qc = useQueryClient();
  const job = useQuery({
    queryKey: ["job", jobId],
    queryFn: () => api<Job>(`/api/jobs/${jobId}`),
    refetchInterval: (q) => (q.state.data && TERMINAL.has(q.state.data.status) ? false : 3000),
  });
  const [lines, setLines] = useState<string[]>([]);
  const [progress, setProgress] = useState<number | null>(null);
  const logRef = useRef<HTMLPreElement>(null);
  const finishedRef = useRef(false);

  // Salida acumulada hasta ahora + WebSocket para lo nuevo.
  useEffect(() => {
    let closed = false;
    api<{ log: string }>(`/api/jobs/${jobId}/log`).then((r) => !closed && setLines(r.log ? r.log.split("\n") : [])).catch(() => undefined);
    const ws = new WebSocket(wsUrl(`/api/ws/jobs/${jobId}`));
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === "log") setLines((l) => [...l.slice(-4000), msg.line]);
      if (msg.type === "progress") setProgress(msg.progress);
      if (msg.type === "status") void qc.invalidateQueries({ queryKey: ["job", jobId] });
    };
    return () => { closed = true; ws.close(); };
  }, [jobId, qc]);

  useEffect(() => { logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [lines]);
  useEffect(() => {
    if (job.data && TERMINAL.has(job.data.status) && !finishedRef.current) {
      finishedRef.current = true;
      onFinished?.(job.data);
    }
  }, [job.data, onFinished]);

  const j = job.data;
  const pct = j ? (TERMINAL.has(j.status) ? (j.status === "done" ? 100 : j.progress) : progress ?? j.progress) : 0;
  return (
    <div className="space-y-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3">
          {j && <JobStatus status={j.status} />}
          <span className="font-mono text-xs text-muted">{j?.tool_id} · {j?.action_id} · {fmtDate(j?.created_at)}</span>
        </div>
        {j && !TERMINAL.has(j.status) && (
          <button className="btn-danger py-1 text-xs" onClick={() => void api(`/api/jobs/${jobId}/cancel`, { method: "POST" })}>
            <Square className="size-3" /> Cancelar
          </button>
        )}
      </div>
      <Meter value={pct} tone={j?.status === "error" ? "bad" : j?.status === "done" ? "ok" : "accent"} />
      <pre ref={logRef} className="max-h-80 min-h-32 overflow-auto rounded-md border border-line bg-bg p-3 font-mono text-[11px] leading-relaxed text-muted">
        {lines.length ? stripAnsi(lines.join("\n")) : "Esperando salida…"}
      </pre>
      {j?.error && <ErrorBox error={j.error.split("\n")[0]} />}
    </div>
  );
}
