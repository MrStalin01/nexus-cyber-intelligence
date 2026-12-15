import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, ExternalLink, KeyRound, Settings, XCircle } from "lucide-react";
import { api } from "@/api/client";
import type { AuditEntry, Provider } from "@/api/types";
import { Card, ErrorBox, PageHeader, Spinner } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";

export default function SettingsPage() {
  const { user } = useAuth();
  const [tab, setTab] = useState<"keys" | "account" | "users" | "audit">("keys");
  const tabs: [typeof tab, string][] = [["keys", "Claves API"], ["account", "Mi cuenta"]];
  if (user?.role === "admin") tabs.push(["users", "Usuarios"], ["audit", "Auditoría"]);
  return (
    <>
      <PageHeader title="Settings" subtitle="Claves de proveedores, cuenta, usuarios y auditoría" icon={<Settings className="size-5" />} />
      <div className="mb-4 flex gap-1 border-b border-line">
        {tabs.map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === k ? "border-accent text-accent" : "border-transparent text-muted hover:text-text"}`}>{label}</button>
        ))}
      </div>
      {tab === "keys" && <ProvidersTab />}
      {tab === "account" && <AccountTab />}
      {tab === "users" && <UsersTab />}
      {tab === "audit" && <AuditTab />}
    </>
  );
}

function TestIcon({ p }: { p: Provider }) {
  if (!p.configured) return null;
  if (p.last_test_ok === true) return <CheckCircle2 className="size-4 text-ok" />;
  if (p.last_test_ok === false) return <XCircle className="size-4 text-bad" />;
  return <CircleHelp className="size-4 text-muted" />;
}

function ProvidersTab() {
  const { user } = useAuth();
  const q = useQuery({ queryKey: ["providers"], queryFn: () => api<Provider[]>("/api/settings/providers") });
  if (q.isLoading) return <Spinner />;
  return (
    <div className="space-y-3">
      <ErrorBox error={q.error} />
      <p className="text-sm text-muted">Todas las integraciones externas son opcionales. Las claves se guardan cifradas y nunca se muestran de nuevo; al guardarlas se hace una llamada mínima real al proveedor para comprobarlas.</p>
      <div className="grid gap-3 xl:grid-cols-2">
        {q.data?.map((p) => <ProviderCard key={p.id} p={p} canEdit={user?.role === "admin"} canTest={user?.role !== "viewer"} />)}
      </div>
    </div>
  );
}

function ProviderCard({ p, canEdit, canTest }: { p: Provider; canEdit: boolean; canTest: boolean }) {
  const qc = useQueryClient();
  const [key, setKey] = useState("");
  const [url, setUrl] = useState("");
  const [verifyTls, setVerifyTls] = useState(true);
  const needsUrl = p.fields?.includes("url") ?? false;
  const done = () => { setKey(""); void qc.invalidateQueries({ queryKey: ["providers"] }); };
  const save = useMutation({
    mutationFn: () => api(`/api/settings/providers/${p.id}`, { method: "PUT", json: needsUrl ? { api_key: key, url: url.trim(), verify_tls: verifyTls } : { api_key: key } }),
    onSuccess: done,
  });
  const test = useMutation({ mutationFn: () => api(`/api/settings/providers/${p.id}/test`, { method: "POST" }), onSuccess: done });
  const del = useMutation({ mutationFn: () => api(`/api/settings/providers/${p.id}`, { method: "DELETE" }), onSuccess: done });
  return (
    <div className="panel p-4 text-sm">
      <div className="mb-1 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-medium"><KeyRound className="size-4 text-accent" />{p.name}<TestIcon p={p} /></div>
        <a href={p.signup} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-xs text-accent hover:underline">Obtener clave <ExternalLink className="size-3" /></a>
      </div>
      <div className="mb-2 text-xs text-muted">Usado por: {p.used_by.join(", ")}{p.free_tier ? " · plan gratuito disponible" : ""}</div>
      {p.notes && <div className="mb-2 text-xs text-muted">{p.notes}</div>}
      {p.configured ? (
        <div className="mb-2 text-xs">
          Configurada ({needsUrl ? p.hint : `…${p.hint || "****"}`}) · {fmtDate(p.updated_at)}
          {p.last_test_message && <div className={p.last_test_ok ? "text-ok" : p.last_test_ok === false ? "text-bad" : "text-muted"}>{p.last_test_message}</div>}
        </div>
      ) : <div className="mb-2 text-xs text-muted">Sin configurar.</div>}
      {canEdit && (
        <form className="flex flex-wrap gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); if (key.trim() && (!needsUrl || url.trim())) save.mutate(); }}>
          {needsUrl && (
            <div className="flex w-full flex-wrap items-center gap-3">
              <input className="input flex-1 font-mono text-xs" type="url" placeholder="URL de la instancia, p. ej. https://misp.mi-red.local" value={url} onChange={(e) => setUrl(e.target.value)} required />
              <label className="flex items-center gap-1.5 text-xs text-muted" title="Desactívalo sólo para instancias propias con certificado autofirmado">
                <input type="checkbox" checked={verifyTls} onChange={(e) => setVerifyTls(e.target.checked)} /> Verificar TLS
              </label>
            </div>
          )}
          <input className="input min-w-0 flex-1 font-mono text-xs" type="password" autoComplete="off" placeholder={p.configured ? "Sustituir clave…" : "Pegar clave API…"} value={key} onChange={(e) => setKey(e.target.value)} />
          <button className="btn-primary" disabled={!key.trim() || (needsUrl && !url.trim()) || save.isPending}>{save.isPending ? "Probando…" : "Guardar"}</button>
        </form>
      )}
      <div className="mt-2 flex gap-2">
        {p.configured && p.testable && canTest && <button className="btn-ghost py-1 text-xs" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? "Probando…" : "Probar"}</button>}
        {p.configured && canEdit && <button className="btn-danger py-1 text-xs" disabled={del.isPending} onClick={() => del.mutate()}>Eliminar</button>}
      </div>
      <div className="mt-2"><ErrorBox error={save.error || test.error || del.error} /></div>
    </div>
  );
}

function AccountTab() {
  const [cur, setCur] = useState(""); const [n1, setN1] = useState(""); const [n2, setN2] = useState("");
  const [ok, setOk] = useState(false);
  const m = useMutation({ mutationFn: () => api("/api/auth/password", { method: "POST", json: { current_password: cur, new_password: n1 } }),
    onSuccess: () => { setOk(true); setCur(""); setN1(""); setN2(""); } });
  return (
    <Card title="Cambiar contraseña" className="max-w-md">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); setOk(false); if (n1 === n2) m.mutate(); }}>
        <input className="input" type="password" placeholder="Contraseña actual" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required />
        <input className="input" type="password" placeholder="Nueva contraseña" autoComplete="new-password" value={n1} onChange={(e) => setN1(e.target.value)} required />
        <input className="input" type="password" placeholder="Repite la nueva contraseña" autoComplete="new-password" value={n2} onChange={(e) => setN2(e.target.value)} required />
        {n2 && n1 !== n2 && <p className="text-xs text-bad">Las contraseñas no coinciden.</p>}
        <ErrorBox error={m.error} />
        {ok && <p className="text-xs text-ok">Contraseña actualizada. Se han cerrado tus otras sesiones.</p>}
        <button className="btn-primary" disabled={m.isPending}>Actualizar</button>
      </form>
    </Card>
  );
}

function UsersTab() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["users"], queryFn: () => api<{ id: number; username: string; role: string; last_login_at: string | null }[]>("/api/users") });
  const [u, setU] = useState(""); const [pw, setPw] = useState(""); const [role, setRole] = useState("analyst");
  const m = useMutation({ mutationFn: () => api("/api/users", { method: "POST", json: { username: u, password: pw, role } }),
    onSuccess: () => { setU(""); setPw(""); void qc.invalidateQueries({ queryKey: ["users"] }); } });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title="Usuarios">
        <table className="w-full text-sm"><tbody className="divide-y divide-line">
          {q.data?.map((x) => <tr key={x.id}><td className="py-2">{x.username}</td><td className="text-muted">{x.role}</td><td className="text-right font-mono text-xs text-muted">{fmtDate(x.last_login_at)}</td></tr>)}
        </tbody></table>
      </Card>
      <Card title="Nuevo usuario">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
          <input className="input" placeholder="Usuario" value={u} onChange={(e) => setU(e.target.value)} required />
          <input className="input" type="password" placeholder="Contraseña (≥12)" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
          <select className="input" value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="viewer">Lector (sólo consulta)</option><option value="analyst">Analista (ejecuta análisis)</option><option value="admin">Administrador</option>
          </select>
          <ErrorBox error={m.error} />
          <button className="btn-primary" disabled={m.isPending}>Crear</button>
        </form>
      </Card>
    </div>
  );
}

function AuditTab() {
  const [outcome, setOutcome] = useState("");
  const q = useQuery({ queryKey: ["audit", outcome], queryFn: () => api<AuditEntry[]>(`/api/audit?limit=300${outcome ? `&outcome=${outcome}` : ""}`), refetchInterval: 15_000 });
  return (
    <Card title="Registro de auditoría" actions={
      <select className="input w-40 py-1 text-xs" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
        <option value="">Todos</option><option value="ok">Correctos</option><option value="denied">Denegados</option><option value="error">Errores</option>
      </select>}>
      <div className="max-h-[60vh] overflow-auto">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-panel text-left uppercase tracking-wider text-muted"><tr><th className="py-2 pr-3">Fecha</th><th className="pr-3">Usuario</th><th className="pr-3">Acción</th><th className="pr-3">Objetivo</th><th className="pr-3">Resultado</th><th>Detalles</th></tr></thead>
          <tbody className="divide-y divide-line">
            {q.data?.map((a) => (
              <tr key={a.id} className="align-top">
                <td className="py-1.5 pr-3 font-mono">{fmtDate(a.ts)}</td><td className="pr-3">{a.username}</td><td className="pr-3 font-mono">{a.action}</td>
                <td className="max-w-[16rem] break-all pr-3 font-mono">{a.target}</td>
                <td className={`pr-3 ${a.outcome === "ok" ? "text-ok" : a.outcome === "denied" ? "text-warn" : "text-bad"}`}>{a.outcome}</td>
                <td className="max-w-md break-all font-mono text-muted">{Object.keys(a.details).length ? JSON.stringify(a.details) : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
