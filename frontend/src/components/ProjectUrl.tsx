import type { Project } from "@/api/types";

/** Selector de proyecto + URL inicial para acciones activas web: sugiere los objetivos autorizados del proyecto. */
export default function ProjectUrl({ projects, projectId, setProjectId, url, setUrl, label = "URL inicial (su host debe estar en el alcance)" }: {
  projects: Project[]; projectId: number | ""; setProjectId: (n: number) => void; url: string; setUrl: (s: string) => void; label?: string;
}) {
  const project = projects.find((p) => p.id === projectId);
  return (
    <div className="grid gap-3 md:grid-cols-2">
      <label className="block">
        <span className="mb-1 block text-xs text-muted">Proyecto</span>
        <select className="input" value={projectId} onChange={(e) => { setProjectId(Number(e.target.value)); setUrl(""); }}>
          {projects.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.targets.length} objetivos)</option>)}
        </select>
      </label>
      <div>
        <label className="block">
          <span className="mb-1 block text-xs text-muted">{label}</span>
          <input className="input font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://app.ejemplo.com/" required />
        </label>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {project?.targets.filter((t) => t.kind !== "cidr").map((t) => (
            <button type="button" key={t.id} onClick={() => setUrl(t.value.startsWith("http") ? t.value : `https://${t.value}/`)}
              className="rounded border border-line px-2 py-0.5 font-mono text-[11px] text-muted hover:text-text">{t.value}{t.is_production ? " · prod" : ""}</button>
          ))}
        </div>
      </div>
    </div>
  );
}
