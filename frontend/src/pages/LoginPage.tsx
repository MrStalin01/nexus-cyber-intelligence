import { useState, type FormEvent } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "@/api/client";
import { useAuth } from "@/lib/auth";
import { ErrorBox } from "@/components/ui";

export default function LoginPage() {
  const { status, refresh } = useAuth();
  const setup = status?.setup_required ?? false;
  const [username, setUsername] = useState(setup ? "admin" : "");
  const [password, setPassword] = useState("");
  const [password2, setPassword2] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (setup && password !== password2) return setError(new Error("Las contraseñas no coinciden."));
    setBusy(true);
    try {
      await api(setup ? "/api/auth/setup" : "/api/auth/login", { method: "POST", json: { username, password } });
      await refresh();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <form onSubmit={submit} className="panel w-full max-w-sm p-6 shadow-2xl shadow-accent/5">
        <div className="mb-6 flex items-center gap-3">
          <ShieldCheck className="size-8 text-accent" />
          <div>
            <div className="font-bold tracking-[0.25em]">NEXUS</div>
            <div className="text-xs uppercase tracking-widest text-muted">Cyber Intelligence</div>
          </div>
        </div>
        <h1 className="mb-1 text-lg font-semibold">{setup ? "Configuración inicial" : "Iniciar sesión"}</h1>
        <p className="mb-5 text-sm text-muted">
          {setup
            ? "Crea la cuenta de administrador. Mínimo 12 caracteres combinando mayúsculas, minúsculas, números o símbolos."
            : "Acceso local a la plataforma."}
        </p>
        <label className="mb-1 block text-xs text-muted">Usuario</label>
        <input className="input mb-3" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
        <label className="mb-1 block text-xs text-muted">Contraseña</label>
        <input className="input mb-3" type="password" autoComplete={setup ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} required />
        {setup && (
          <>
            <label className="mb-1 block text-xs text-muted">Repite la contraseña</label>
            <input className="input mb-3" type="password" autoComplete="new-password" value={password2} onChange={(e) => setPassword2(e.target.value)} required />
          </>
        )}
        <div className="mb-3"><ErrorBox error={error} /></div>
        <button className="btn-primary w-full" disabled={busy}>{busy ? "Comprobando…" : setup ? "Crear administrador" : "Entrar"}</button>
        <p className="mt-5 text-center text-[11px] leading-relaxed text-muted">
          Uso exclusivo sobre sistemas propios o con autorización expresa. Toda acción queda registrada en el log de auditoría.
        </p>
      </form>
    </div>
  );
}
