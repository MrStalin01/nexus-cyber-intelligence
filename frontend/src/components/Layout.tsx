import { NavLink, Outlet } from "react-router-dom";
import clsx from "clsx";
import { LogOut, ShieldCheck } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { NAV } from "./nav";
import { useAuth } from "@/lib/auth";
import { api } from "@/api/client";

export default function Layout() {
  const { user, logout } = useAuth();
  const health = useQuery({ queryKey: ["health"], queryFn: () => api<{ status: string; version: string }>("/api/health"), refetchInterval: 15_000 });
  return (
    <div className="flex h-full">
      <aside className="flex w-60 shrink-0 flex-col border-r border-line bg-panel/60">
        <div className="flex items-center gap-2 border-b border-line px-4 py-4">
          <ShieldCheck className="size-6 text-accent" />
          <div className="leading-tight">
            <div className="text-sm font-bold tracking-[0.2em]">NEXUS</div>
            <div className="text-[10px] uppercase tracking-widest text-muted">Cyber Intelligence</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto px-2 py-3">
          {NAV.map(({ to, label, icon: Icon }, i) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                clsx(
                  "group mb-0.5 flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors",
                  isActive ? "bg-accent/10 text-accent" : "text-muted hover:bg-panel-2 hover:text-text",
                  i === 10 && "mt-3",
                )
              }
            >
              <Icon className="size-4 shrink-0" />
              <span className="truncate">{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-line p-3 text-xs">
          <div className="mb-2 flex items-center gap-2 text-muted">
            <span className={clsx("size-2 rounded-full", health.data?.status === "ok" ? "bg-ok shadow-[0_0_6px] shadow-ok" : "bg-bad")} />
            API {health.data ? `v${health.data.version}` : "sin conexión"}
          </div>
          <div className="flex items-center justify-between">
            <span className="truncate">
              <span className="text-text">{user?.username}</span> <span className="text-muted">· {user?.role}</span>
            </span>
            <button className="rounded p-1 text-muted hover:text-bad" title="Cerrar sesión" onClick={() => void logout()}>
              <LogOut className="size-4" />
            </button>
          </div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-[1600px] px-6 py-6">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
