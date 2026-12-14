import {
  Activity, Binary, FileSearch, FileText, Globe2, Network, Radar, Search, Settings, ShieldAlert, Wrench, Globe, MapPin,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

export interface NavItem { to: string; label: string; icon: LucideIcon; module?: string }

// Orden definido en el requisito de navegación lateral.
export const NAV: NavItem[] = [
  { to: "/", label: "Dashboard", icon: Activity },
  { to: "/osint", label: "OSINT", icon: Search, module: "osint" },
  { to: "/ip", label: "IP Intelligence", icon: MapPin, module: "ip" },
  { to: "/network", label: "Network Scanner", icon: Network, module: "network" },
  { to: "/websec", label: "Web Security", icon: ShieldAlert, module: "websec" },
  { to: "/cti", label: "Threat Intelligence", icon: Radar, module: "cti" },
  { to: "/geo", label: "Geo Intelligence", icon: Globe2, module: "geo" },
  { to: "/dns", label: "DNS & Domains", icon: Globe, module: "dns" },
  { to: "/forensics", label: "File Forensics", icon: FileSearch, module: "forensics" },
  { to: "/utilities", label: "Utilities", icon: Binary, module: "utilities" },
  { to: "/tools", label: "Tool Manager", icon: Wrench },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/settings", label: "Settings", icon: Settings },
];
