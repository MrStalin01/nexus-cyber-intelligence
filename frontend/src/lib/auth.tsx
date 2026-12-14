import { createContext, useContext, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import type { AuthStatus, User } from "@/api/types";

interface AuthCtx {
  status: AuthStatus | undefined;
  user: User | null;
  loading: boolean;
  refresh: () => Promise<unknown>;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["auth"], queryFn: () => api<AuthStatus>("/api/auth/status"), staleTime: 30_000 });
  const value: AuthCtx = {
    status: q.data,
    user: q.data?.user ?? null,
    loading: q.isLoading,
    refresh: () => qc.invalidateQueries({ queryKey: ["auth"] }),
    logout: async () => {
      await api("/api/auth/logout", { method: "POST" }).catch(() => undefined);
      qc.clear();
      await qc.invalidateQueries({ queryKey: ["auth"] });
    },
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth fuera de AuthProvider");
  return c;
}
