export type ToolState =
  | "available" | "not_installed" | "needs_config" | "unsupported_platform" | "error" | "running" | "stopped";

export interface User { id: number; username: string; role: "admin" | "analyst" | "viewer" }

export interface AuthStatus { setup_required: boolean; authenticated: boolean; user: User | null; csrf_token: string | null }

export interface InstallStep { method: string; packages: string[]; repo?: string | null; image?: string | null; notes?: string | null; requires_root: boolean }

export interface Tool {
  id: string; name: string; description: string; category: string; license: string; homepage: string; docs?: string | null;
  platforms: string[];
  integration: { mode: string; status: "implemented" | "detection" | "planned" | "unavailable"; notes?: string | null };
  executables: string[]; dependencies: string[]; requirements: string[]; api_keys: string[]; requires_privileges: boolean;
  notes: string[];
  service?: { health_url?: string | null; open_url?: string | null; default_port?: number | null } | null;
  status: { id: string; installed: boolean; path?: string | null; version?: string | null; state: ToolState; message?: string | null; privileged: boolean };
  custom_path: string | null; enabled: boolean;
  actions: { id: string; name: string; description: string; active: boolean; requires_privileges: boolean; timeout_s: number }[];
  install_plan: { platform: string; steps: InstallStep[] };
  current_platform: string;
}

export interface JobSummary {
  id: string; tool_id: string; action_id: string; status: string; target?: string | null; created_at: string; created_by: string;
}

export interface SystemStatus {
  version: string; platform: string; distro: string | null; python: string; uptime_s: number;
  host: { cpu_percent: number; cpu_count: number; mem_total: number; mem_used_percent: number; disk_total: number; disk_used_percent: number };
  tools: { total: number; by_state: Record<string, number>; needs_config: string[]; implemented: string[] };
  docker: { installed: boolean; running: boolean; version?: string; message?: string; containers: { name: string; image: string; state: string; status: string }[] };
  jobs: { by_status: Record<string, number>; last_7d: number; recent: JobSummary[] };
  projects: number;
  security: { denied_actions_7d: number };
}

export interface Provider {
  id: string; name: string; category: string; used_by: string[]; docs: string; signup: string; free_tier: boolean; testable: boolean;
  notes: string; configured: boolean; hint: string | null; updated_at: string | null; last_test_at: string | null;
  last_test_ok: boolean | null; last_test_message: string | null;
}

export interface AuthorizedTarget {
  id: number; kind: string; value: string; include_subdomains: boolean; is_production: boolean; attestation: string; authorized_by: string; created_at: string;
}

export interface Project { id: number; name: string; description: string; created_by: string; created_at: string; archived: boolean; targets: AuthorizedTarget[] }

export interface AuditEntry { id: number; ts: string; username: string | null; action: string; target: string | null; outcome: string; ip: string | null; details: Record<string, unknown> }
