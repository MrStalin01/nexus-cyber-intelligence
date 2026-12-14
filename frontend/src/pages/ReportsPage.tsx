import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileText, FolderPlus, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "@/api/client";
import type { Project } from "@/api/types";
import { Card, Empty, ErrorBox, PageHeader, Spinner } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

export default function ReportsPage() {
  const { user } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["projects"], queryFn: () => api<Project[]>("/api/projects") });
  const [name, setName] = useState(""); const [desc, setDesc] = useState("");
  const [sel, setSel] = useState<number | null>(null);
  const create = useMutation({
    mutationFn: () => api<Project>("/api/projects", { method: "POST", json: { name, description: desc } }),
    onSuccess: (p) => { setName(""); setDesc(""); setSel(p.id); void qc.invalidateQueries({ queryKey: ["projects"] }); },
  });
  const canEdit = user?.role !== "viewer";
  const project = q.data?.find((p) => p.id === sel) ?? q.data?.[0];
  return (
    <>
      <PageHeader title="Reports" subtitle="Proyectos de investigación, alcance autorizado e informes" icon={<FileText className="size-5" />} />
      <div className="grid gap-4 lg:grid-cols-[20rem_1fr]">
        <div className="space-y-4">
          {canEdit && (
            <Card title={<span className="flex items-center gap-2"><FolderPlus className="size-3.5" /> Nuevo proyecto</span>}>
              <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
                <input className="input" placeholder="Nombre" value={name} onChange={(e) => setName(e.target.value)} required minLength={2} />
                <textarea className="input min-h-20" placeholder="Descripción" value={desc} onChange={(e) => setDesc(e.target.value)} />
                <ErrorBox error={create.error} />
                <button className="btn-primary w-full" disabled={create.isPending}>Crear proyecto</button>
              </form>
            </Card>
          )}
          <Card title="Proyectos">
            {q.isLoading ? <Spinner /> : !q.data?.length ? <Empty>Sin proyectos.</Empty> : (
              <ul className="space-y-1">
                {q.data.map((p) => (
                  <li key={p.id}>
                    <button onClick={() => setSel(p.id)} className={`w-full rounded px-2 py-1.5 text-left text-sm ${project?.id === p.id ? "bg-accent/10 text-accent" : "hover:bg-panel-2"}`}>
                      {p.name}<span className="ml-2 text-xs text-muted">{p.targets.length} objetivos</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
        {project ? <ProjectDetail project={project} canEdit={canEdit} /> : <Empty>Crea un proyecto para definir los objetivos autorizados antes de cualquier análisis activo.</Empty>}
      </div>
    </>
  );
}

function ProjectDetail({ project, canEdit }: { project: Project; canEdit: boolean }) {
  const qc = useQueryClient();
  const [value, setValue] = useState(""); const [att, setAtt] = useState("");
  const [sub, setSub] = useState(false); const [prod, setProd] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["projects"] });
  const add = useMutation({
    mutationFn: () => api(`/api/projects/${project.id}/targets`, { method: "POST", json: { value, attestation: att, include_subdomains: sub, is_production: prod } }),
    onSuccess: () => { setValue(""); setAtt(""); setSub(false); setProd(false); void refresh(); },
  });
  const del = useMutation({ mutationFn: (id: number) => api(`/api/projects/${project.id}/targets/${id}`, { method: "DELETE" }), onSuccess: refresh });
  return (
    <div className="space-y-4">
      <Card title={project.name}>
        <p className="text-sm text-muted">{project.description || "Sin descripción."}</p>
        <p className="mt-2 text-xs text-muted">Creado por {project.created_by} · {fmtDate(project.created_at)}</p>
      </Card>
      <Card title={<span className="flex items-center gap-2"><ShieldCheck className="size-3.5" /> Objetivos autorizados (alcance)</span>}>
        <p className="mb-3 text-xs text-muted">
          Los análisis activos (escaneos, auditorías web) sólo se ejecutan contra estos objetivos. Redes privadas hasta /16 y públicas hasta /24.
          Cada objetivo exige una declaración de autorización que queda en el log de auditoría.
        </p>
        {project.targets.length === 0 ? <Empty>Sin objetivos autorizados.</Empty> : (
          <table className="mb-4 w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted"><tr><th className="py-2">Objetivo</th><th>Tipo</th><th>Autorización</th><th>Por</th><th /></tr></thead>
            <tbody className="divide-y divide-line">
              {project.targets.map((t) => (
                <tr key={t.id} className="align-top">
                  <td className="py-2 font-mono text-xs">{t.value}{t.include_subdomains && <span className="text-muted"> (+subdominios)</span>}{t.is_production && <span className="ml-1 rounded border border-warn/40 px-1 text-[10px] text-warn">PRODUCCIÓN</span>}</td>
                  <td className="text-xs text-muted">{t.kind}</td>
                  <td className="max-w-sm text-xs text-muted">{t.attestation}</td>
                  <td className="text-xs">{t.authorized_by}</td>
                  <td className="text-right">{canEdit && <button className="text-muted hover:text-bad" title="Quitar" onClick={() => del.mutate(t.id)}><Trash2 className="size-4" /></button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {canEdit && (
          <form className="grid gap-2 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
            <input className="input font-mono" placeholder="192.168.1.0/24 · 10.0.0.5 · ejemplo.com · https://app.ejemplo.com/" value={value} onChange={(e) => setValue(e.target.value)} required />
            <input className="input" placeholder="Autorización: p. ej. «Red propia de mi casa, soy el titular»" value={att} onChange={(e) => setAtt(e.target.value)} required minLength={15} />
            <label className="flex items-center gap-2 text-xs text-muted"><input type="checkbox" checked={sub} onChange={(e) => setSub(e.target.checked)} /> Incluir subdominios</label>
            <label className="flex items-center gap-2 text-xs text-muted"><input type="checkbox" checked={prod} onChange={(e) => setProd(e.target.checked)} /> Es un entorno de producción (bloquea pruebas de explotación)</label>
            <div className="md:col-span-2"><ErrorBox error={add.error || del.error} /></div>
            <div><button className="btn-primary" disabled={add.isPending}>Autorizar objetivo</button></div>
          </form>
        )}
      </Card>
      <Card title="Informes"><Empty>La exportación de informes (PDF, HTML, JSON, CSV) se implementa en la Fase 5.</Empty></Card>
    </div>
  );
}
