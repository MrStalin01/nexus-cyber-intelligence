import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, RefreshCw, Wrench, X } from "lucide-react";
import { api } from "@/api/client";
import type { Tool } from "@/api/types";
import { Card, ErrorBox, IntegrationBadge, PageHeader, Spinner, StateBadge } from "@/components/ui";
import { useAuth } from "@/lib/auth";

const CATEGORIES: Record<string, string> = {
  network: "Red", osint: "OSINT", websec: "Web", cti: "CTI", geo: "Geo", dns: "DNS", forensics: "Forense", service: "Servicio",
};

export default function ToolsPage() {
  const q = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools") });
  const [filter, setFilter] = useState("");
  const [cat, setCat] = useState("");
  const [state, setState] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  const tools = useMemo(() => (q.data ?? []).filter((t) =>
    (!cat || t.category === cat) && (!state || t.status.state === state) &&
    (!filter || `${t.name} ${t.description}`.toLowerCase().includes(filter.toLowerCase()))), [q.data, filter, cat, state]);
  const sel = q.data?.find((t) => t.id === selected) ?? null;

  return (
    <>
      <PageHeader title="Tool Manager" subtitle="Estado real de cada herramienta detectado en este equipo" icon={<Wrench className="size-5" />}
        actions={<button className="btn-ghost" onClick={() => void q.refetch()} disabled={q.isFetching}><RefreshCw className={q.isFetching ? "size-4 animate-spin" : "size-4"} /> Volver a comprobar</button>} />
      <div className="mb-4 flex flex-wrap gap-2">
        <input className="input max-w-xs" placeholder="Buscar…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <select className="input max-w-[13rem]" value={cat} onChange={(e) => setCat(e.target.value)}>
          <option value="">Todas las categorías</option>
          {Object.entries(CATEGORIES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select className="input max-w-[12rem]" value={state} onChange={(e) => setState(e.target.value)}>
          <option value="">Todos los estados</option>
          <option value="available">Disponible</option><option value="running">En marcha</option><option value="stopped">Detenido</option>
          <option value="needs_config">Requiere configuración</option><option value="not_installed">No instalado</option>
        </select>
      </div>
      <ErrorBox error={q.error} />
      {q.isLoading && <Spinner label="Comprobando herramientas…" />}
      <div className="flex gap-4">
        <div className="panel min-w-0 flex-1 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-line text-left text-xs uppercase tracking-wider text-muted">
              <tr><th className="px-4 py-3">Herramienta</th><th className="px-2">Categoría</th><th className="px-2">Estado</th><th className="px-2">Versión</th><th className="px-2">Integración</th>{!sel && <th className="px-2">Licencia</th>}</tr>
            </thead>
            <tbody className="divide-y divide-line">
              {tools.map((t) => (
                <tr key={t.id} onClick={() => setSelected(t.id)}
                    className={`cursor-pointer hover:bg-panel-2 ${selected === t.id ? "bg-accent/5" : ""}`}>
                  <td className="px-4 py-2.5"><div className="font-medium">{t.name}</div><div className="max-w-md truncate text-xs text-muted">{t.description}</div></td>
                  <td className="whitespace-nowrap px-2 text-muted">{CATEGORIES[t.category]}</td>
                  <td className="px-2"><StateBadge state={t.status.state} /></td>
                  <td className="px-2 font-mono text-xs">{t.status.version ?? "—"}</td>
                  <td className="px-2"><IntegrationBadge status={t.integration.status} /></td>
                  {!sel && <td className="px-2 text-xs text-muted">{t.license}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {sel && <ToolDetail tool={sel} onClose={() => setSelected(null)} />}
      </div>
    </>
  );
}

function ToolDetail({ tool, onClose }: { tool: Tool; onClose: () => void }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const [path, setPath] = useState(tool.custom_path ?? "");
  const save = useMutation({
    mutationFn: (custom_path: string | null) => api<Tool>(`/api/tools/${tool.id}/config`, { method: "PUT", json: { custom_path, enabled: tool.enabled } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["tools"] }),
  });
  const plan = tool.install_plan;
  return (
    <aside className="panel w-[26rem] shrink-0 self-start p-4 text-sm">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div><h2 className="text-base font-semibold">{tool.name}</h2><p className="text-muted">{tool.description}</p></div>
        <button onClick={onClose} className="text-muted hover:text-text"><X className="size-4" /></button>
      </div>
      <div className="mb-4 flex flex-wrap items-center gap-2"><StateBadge state={tool.status.state} /><IntegrationBadge status={tool.integration.status} /></div>
      {tool.status.message && <p className="mb-3 text-xs text-muted">{tool.status.message}</p>}
      <dl className="mb-4 grid grid-cols-[8rem_1fr] gap-y-1.5 text-xs">
        <dt className="text-muted">Ruta</dt><dd className="break-all font-mono">{tool.status.path ?? "—"}</dd>
        <dt className="text-muted">Versión</dt><dd className="font-mono">{tool.status.version ?? "—"}</dd>
        <dt className="text-muted">Plataformas</dt><dd>{tool.platforms.join(", ")}</dd>
        <dt className="text-muted">Modo</dt><dd>{tool.integration.mode}</dd>
        <dt className="text-muted">Licencia</dt><dd>{tool.license}</dd>
        {tool.requires_privileges && (<><dt className="text-muted">Privilegios</dt><dd>{tool.status.privileged ? "Sí (root/cap_net_raw)" : "No — algunas acciones no estarán disponibles"}</dd></>)}
        {tool.dependencies.length > 0 && (<><dt className="text-muted">Dependencias</dt><dd>{tool.dependencies.join(", ")}</dd></>)}
        {tool.api_keys.length > 0 && (<><dt className="text-muted">Claves opcionales</dt><dd>{tool.api_keys.join(", ")}</dd></>)}
      </dl>
      {tool.integration.notes && <p className="mb-3 rounded border border-line bg-panel-2 p-2 text-xs text-muted">{tool.integration.notes}</p>}
      {tool.requirements.map((r) => <p key={r} className="mb-1 text-xs text-muted">• {r}</p>)}

      {tool.actions.length > 0 && (
        <div className="mb-4 mt-3">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted">Acciones permitidas</h3>
          <ul className="space-y-1.5">{tool.actions.map((a) => (
            <li key={a.id} className="text-xs"><span className="font-medium text-text">{a.name}</span>{a.active && <span className="ml-1 text-warn">· activa (requiere alcance)</span>}{a.requires_privileges && <span className="ml-1 text-muted">· privilegios</span>}<div className="text-muted">{a.description}</div></li>
          ))}</ul>
        </div>
      )}

      <Card title={`Instalación (${plan.platform})`} className="mb-4 bg-panel-2">
        {plan.steps.length === 0 ? <p className="text-xs text-muted">Sin método de instalación definido para esta plataforma.</p> : (
          <ul className="space-y-2 text-xs">
            {plan.steps.map((s, i) => (
              <li key={i}>
                <span className="font-mono text-accent">{s.method}</span>
                {s.packages.length > 0 && <span className="font-mono"> {s.packages.join(" ")}</span>}
                {s.repo && <div className="break-all font-mono text-muted">{s.repo}</div>}
                {s.image && <div className="font-mono text-muted">{s.image}</div>}
                {s.notes && <div className="text-muted">{s.notes}</div>}
              </li>
            ))}
          </ul>
        )}
        <p className="mt-3 text-[11px] text-muted">La instalación gestionada desde la interfaz (con plan previo y confirmación) llega en la Fase 3. Mientras tanto, instálala con el gestor de paquetes (en Kali: sudo apt install …) y pulsa «Volver a comprobar».</p>
      </Card>

      {user?.role === "admin" && (
        <div className="mb-3">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted">Ruta del ejecutable</h3>
          <div className="flex gap-2">
            <input className="input font-mono text-xs" placeholder={`/ruta/absoluta/${tool.executables[0] ?? ""}`} value={path} onChange={(e) => setPath(e.target.value)} />
            <button className="btn-ghost" disabled={save.isPending} onClick={() => save.mutate(path.trim() || null)}>Guardar</button>
          </div>
          <div className="mt-2"><ErrorBox error={save.error} /></div>
        </div>
      )}
      <div className="flex flex-wrap gap-3 text-xs">
        <a className="inline-flex items-center gap-1 text-accent hover:underline" href={tool.homepage} target="_blank" rel="noreferrer noopener">Proyecto <ExternalLink className="size-3" /></a>
        {tool.docs && <a className="inline-flex items-center gap-1 text-accent hover:underline" href={tool.docs} target="_blank" rel="noreferrer noopener">Documentación <ExternalLink className="size-3" /></a>}
      </div>
    </aside>
  );
}
