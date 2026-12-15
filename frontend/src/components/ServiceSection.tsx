import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Play, Square } from "lucide-react";
import { api } from "@/api/client";
import type { Tool } from "@/api/types";
import { ErrorBox } from "@/components/ui";
import { useAuth } from "@/lib/auth";

/** Arranque/parada de un servicio local gestionado por NEXUS (SpiderFoot, ZAP, OSINT Framework…) y sus logs. */
export default function ServiceSection({ tool }: { tool: Tool }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const [showLogs, setShowLogs] = useState(false);
  const rt = tool.service_runtime!;
  const refresh = () => setTimeout(() => void qc.invalidateQueries({ queryKey: ["tools"] }), 1500);
  const ctl = useMutation({ mutationFn: (verb: "start" | "stop") => api(`/api/tools/${tool.id}/service/${verb}`, { method: "POST" }), onSuccess: refresh });
  const logs = useQuery({ queryKey: ["svc-logs", tool.id], queryFn: () => api<{ log: string }>(`/api/tools/${tool.id}/service/logs`), enabled: showLogs, refetchInterval: showLogs ? 3000 : false });
  const responding = tool.status.state === "running";
  return (
    <div className="mb-4">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted">Servicio</h3>
      <p className="mb-2 text-xs text-muted">
        {responding ? "Responde" : rt.managed_running ? "Arrancando (aún no responde)…" : "Detenido"}
        {rt.managed_running && rt.pid ? ` · iniciado por NEXUS (pid ${rt.pid})` : responding ? " · iniciado fuera de NEXUS" : ""}
      </p>
      <div className="flex flex-wrap gap-2">
        {user?.role !== "viewer" && !rt.managed_running && !responding && tool.status.installed && (
          <button className="btn-ghost py-1 text-xs" disabled={ctl.isPending} onClick={() => ctl.mutate("start")}><Play className="size-3" /> Iniciar</button>
        )}
        {user?.role !== "viewer" && rt.managed_running && (
          <button className="btn-danger py-1 text-xs" disabled={ctl.isPending} onClick={() => ctl.mutate("stop")}><Square className="size-3" /> Detener</button>
        )}
        {responding && rt.open_url && (
          <a className="btn-primary py-1 text-xs" href={rt.open_url} target="_blank" rel="noreferrer noopener"><ExternalLink className="size-3" /> Abrir</a>
        )}
        <button className="btn-ghost py-1 text-xs" onClick={() => setShowLogs((v) => !v)}>{showLogs ? "Ocultar logs" : "Ver logs"}</button>
      </div>
      <div className="mt-2"><ErrorBox error={ctl.error} /></div>
      {showLogs && <pre className="mt-2 max-h-60 overflow-auto rounded border border-line bg-bg p-2 font-mono text-[10px] text-muted">{logs.data?.log || "Sin registros todavía."}</pre>}
    </div>
  );
}
