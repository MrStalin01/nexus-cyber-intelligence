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
  service_runtime: { managed_running: boolean; pid: number | null; open_url: string | null } | null;
  managed_install: { method: string; packages: string[]; location: string | null; installed_by: string; installed_at: string; updated_at: string } | null;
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
  last_test_ok: boolean | null; last_test_message: string | null; fields?: string[];
}

export interface AuthorizedTarget {
  id: number; kind: string; value: string; include_subdomains: boolean; is_production: boolean; attestation: string; authorized_by: string; created_at: string;
}

export interface Project { id: number; name: string; description: string; created_by: string; created_at: string; archived: boolean; targets: AuthorizedTarget[] }

export interface AuditEntry { id: number; ts: string; username: string | null; action: string; target: string | null; outcome: string; ip: string | null; details: Record<string, unknown> }

export interface PlanStep { description: string; argv: string[] | null; cwd: string | null; internal: string | null; manual: boolean }
export interface InstallPlan {
  tool_id: string; op: "install" | "update" | "uninstall"; method: string | null; supported: boolean; reason: string | null;
  requires_root: boolean; steps: PlanStep[]; packages: string[]; location: string | null; notes: string[]; plan_id: string;
}
export interface Job {
  id: string; tool_id: string; action_id: string; params: Record<string, unknown>; project_id: number | null; status: string;
  progress: number; created_by: string; created_at: string; started_at: string | null; finished_at: string | null;
  exit_code: number | null; tool_version: string | null; privileged: boolean; command: unknown[]; result?: Record<string, unknown> | null;
  error?: string | null;
}
export interface Activity {
  days: { date: string; done: number; error: number; cancelled: number; running: number }[];
  by_tool: { tool_id: string; count: number }[];
  events: { ts: string; username: string | null; action: string; target: string | null; outcome: string }[];
}

// Resultado parseado de Nmap (backend: tools/adapters/nmap/adapter.py · parse_nmap_xml)
export interface NmapPort {
  protocol: string; port: number; state: string | null; reason: string | null;
  service?: { name?: string; product?: string; version?: string; extrainfo?: string; ostype?: string; method?: string; conf?: string; cpe?: string[] };
}
export interface NmapHost {
  state: string | null; reason: string | null; ip?: string; mac?: string; vendor?: string | null; distance?: number;
  addresses: { addr: string; type: string; vendor?: string }[]; hostnames: { name: string; type: string }[];
  ports: NmapPort[]; os: { name: string; accuracy: number }[];
  role?: string | null; os_hint?: string | null; ttl?: number | null; // L0p4Map
}
export interface NmapResult {
  scanner: "nmap" | "rustscan" | "l0p4map"; version: string | null; args: string | null; start: number | null; finished: number | null;
  elapsed_s: number | null; exit: string | null; summary: string | null; hosts_up: number | null; hosts_down: number | null;
  hosts: NmapHost[]; note?: string; warnings?: string[]; imported?: boolean; imported_from?: string;
}

// IP Intelligence (backend: api/intel_routes.py)
export interface IntelSourceResult {
  id: string; name: string; what: string; provider: string | null; key_required: boolean; link: string | null;
  status: "ok" | "no_data" | "error" | "not_configured" | "skipped"; data: Record<string, unknown> | null;
  error: string | null; fetched_at: string | null; cached: boolean;
}
export interface IpSignal { source: string; label: string; value: string; level: "ok" | "warn" | "bad"; detail: string }
export interface IpLookup {
  ip: string; reverse_dns: string | null; queried_at: string;
  classification: { ip: string; version: number; kind: string; is_public: boolean; ipv4_mapped?: string };
  sources: IntelSourceResult[];
  summary: {
    geo?: { lat: number; lon: number; city?: string; region?: string; country?: string; source: string; fetched_at: string; accuracy: string };
    asn?: { asn: string; name?: string; source: string };
    hostname?: { value: string; source: string };
    network?: { name?: string; cidr?: string[]; organization?: string; country?: string; abuse_email?: string; source: string };
    signals: IpSignal[];
  };
}
export interface IpHistoryRow { ip: string; last: string; sources: number; country: string | null; org: string | null; abuse_score: number | null }

// DNS & Domains
export interface DomainLookup {
  domain: string; queried_at: string; sources: IntelSourceResult[];
  summary: {
    resolves_to?: string[]; mail?: string[]; dnssec?: boolean;
    email?: { spf: string | null; dmarc: string | null; dmarc_policy?: string | null; notes: string[] };
    registration?: { registrar?: string; registered?: string; expires?: string };
    tls?: { valid: boolean; days_left: number; issuer: string | null; protocol: string | null; verify_error?: string | null };
    subdomains?: number;
  };
}
export interface DomainHistoryRow { domain: string; last: string; registrar: string | null; expires: string | null; tls_days_left: number | null }

// Threat Intelligence (backend: intel/threat.py, intel/attack.py)
export type IocType = "ip" | "domain" | "url" | "md5" | "sha1" | "sha256";
export interface ThreatLookup {
  indicator: string; type: IocType; info: Record<string, unknown>; queried_at: string; sources: IntelSourceResult[];
  summary: { verdict: "malicious" | "suspicious" | "clean" | "unknown"; signals: IpSignal[]; tags: string[]; malware: string[];
    attack: { id: string; name: string }[]; answered: number; note: string };
}
export interface ThreatHistoryRow { indicator: string; type: IocType; last: string; verdict: ThreatLookup["summary"]["verdict"]; malware: string[] }
export interface ThreatSourceInfo { id: string; name: string; provider: string | null; what: string; kinds: IocType[]; configured: boolean | null }
export interface AttackStatus {
  installed: boolean; source: string; url: string; license: string; size: string; location: string; confirm_required?: boolean;
  name?: string; version?: string; modified?: string; downloaded_at?: string; counts?: Record<string, number>;
}
export interface AttackMatrix { version: string; modified: string; tactics: { id: string; shortname: string; name: string; techniques: { id: string; name: string; subs: number }[] }[] }
export interface AttackRef { id: string; name: string; url?: string }
export interface AttackTechnique {
  id: string; name: string; url: string; is_sub: boolean; parent: string | null; parent_name?: string | null; tactics: string[]; platforms: string[];
  description: string; modified: string; groups: AttackRef[]; software: AttackRef[]; mitigations: AttackRef[]; subtechniques: AttackRef[];
}
export interface AttackGroupRow { id: string; name: string; aliases: string[]; techniques: number; url: string }

// Geo Intelligence (backend: intel/geo.py)
export type Verdict = ThreatLookup["summary"]["verdict"];
export interface GeoPoint {
  ip: string; lat: number; lon: number; city?: string | null; region?: string | null; country?: string | null; org?: string | null;
  source: string; fetched_at: string; ioc: { verdict: Verdict; malware: string[]; checked_at: string | null } | null;
}
export interface GeoCountry { ips: number; iocs: number; malicious: number; suspicious: number }
export interface GeoLayer {
  points: GeoPoint[]; countries: Record<string, GeoCountry>; unlocated_iocs: { ip: string; verdict: Verdict; checked_at: string | null }[];
  source: { id: string; name: string; link: string; oldest: string | null; newest: string | null }; accuracy: string;
}

// File Forensics (backend: intel/forensics.py)
export interface FxIndicator { level: "bad" | "warn" | "info"; label: string; detail: string }
export interface FxSection { name: string; entropy: number; exec: boolean; write: boolean; virtual_size?: number; raw_size?: number; size?: number }
export interface FxPe {
  format: "PE"; error?: string; machine: string; is_dll: boolean; is_driver: boolean; is_64: boolean; dotnet: boolean; compile_time: number;
  subsystem: string; entry_point: string; image_base: string; imphash: string | null; signed: boolean; sections: FxSection[];
  imports: Record<string, string[]>; import_count: number; exports: string[]; suspicious_apis: Record<string, string[]>; packers: string[]; overlay: number;
}
export interface FxElf {
  format: "ELF"; error?: string; machine: string; class: number; type: string; entry_point: string; interpreter: string | null; static: boolean;
  stripped: boolean; pie: boolean; nx_stack: boolean; sections: FxSection[]; needed: string[]; imported_symbols: string[]; packers: string[];
}
export interface FxResult {
  filename: string; size: number; hashes: { md5: string; sha1: string; sha256: string }; entropy: number;
  type: { signature: { description: string; mime: string; extensions: string[] } | null; libmagic: string | null; extension: string };
  pe: FxPe | null; elf: FxElf | null;
  office: { entries: number; ooxml: boolean; macros: string[]; external_targets: string[]; executables_inside: string[] } | null;
  pdf: Record<string, number> | null;
  strings: { urls: string[]; ips: string[]; emails: string[]; registry: string[]; paths: string[]; total: number };
  metadata: { status: "ok" | "error" | "not_installed"; error?: string; groups?: Record<string, Record<string, string | number | boolean | null>>; count?: number };
  indicators: FxIndicator[];
}
export interface FxSummary {
  id: string; filename: string; size: number; sha256: string; md5: string; sha1: string; file_type: string | null; indicators: number;
  created_by: string; created_at: string; levels: { bad: number; warn: number; info: number };
}
export interface FxAnalysis extends FxSummary { result: FxResult }
