import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Construction } from "lucide-react";
import { api } from "@/api/client";
import type { Tool } from "@/api/types";
import { Card, IntegrationBadge, PageHeader, StateBadge } from "@/components/ui";
import type { NavItem } from "@/components/nav";

// Módulos cuya interfaz se construye en la Fase 4. No se muestran botones sin función:
// sólo qué incluirá el módulo y el estado real de las herramientas de las que depende.
const MODULES: Record<string, { phase: string; features: string[]; tools: string[] }> = {
  osint: { phase: "Fase 4.3", tools: ["sherlock", "theharvester", "amass", "spiderfoot", "recon-ng", "photon", "maltego", "osint-framework", "exiftool"],
    features: ["Búsqueda de nombres de usuario", "Investigación de dominios y correos publicados", "Subdominios, DNS y WHOIS", "Metadatos de archivos", "Grafo de relaciones entre entidades", "Investigaciones guardadas por proyecto"] },
  ip: { phase: "Fase 4.2", tools: [],
    features: ["Pública/privada, geolocalización aproximada con radio de precisión", "ASN, ISP, organización, DNS inverso", "Reputación y abuso (AbuseIPDB, VirusTotal)", "Servicios expuestos (Shodan, Censys)", "VPN/proxy/Tor cuando la fuente lo indique", "Fuente y fecha de cada dato; mapa"] },
  network: { phase: "Fase 4.1", tools: ["nmap", "l0p4map", "rustscan"],
    features: ["Selección de red o host autorizados", "Perfiles: descubrimiento, puertos, servicios/versiones, SO", "Progreso en vivo", "Tabla de hosts y puertos", "Topología de red", "Histórico y comparación de escaneos"] },
  websec: { phase: "Fase 4.6", tools: ["zap", "nikto", "nuclei", "shannon"],
    features: ["Cabeceras HTTP y TLS", "Tecnologías y versiones", "Configuraciones inseguras", "Vulnerabilidades conocidas (plantillas no intrusivas por defecto)", "Shannon en modo sólo análisis", "Clasificación por criticidad e informes"] },
  cti: { phase: "Fase 4.5", tools: ["cti360"],
    features: ["Repositorio local de IOC (IP, dominios, hashes, URL)", "abuse.ch, OTX, VirusTotal, AbuseIPDB", "MITRE ATT&CK local", "MISP y OpenCTI si hay instancia", "Radar CTI 360 (cuando se repare el paquete original)", "Mapas y gráficos de amenazas"] },
  geo: { phase: "Fase 4.7", tools: ["gods-eye-view"],
    features: ["God's Eye View como servicio gestionado (globo 3D, satélites, vuelos, barcos)", "Mapa propio con IP investigadas, IOC por país y hosts", "Capas geográficas"] },
  dns: { phase: "Fase 4.4", tools: ["amass", "subfinder", "theharvester"],
    features: ["A/AAAA/MX/TXT/NS/SOA/CAA", "WHOIS y RDAP", "DNS inverso", "Certificate Transparency (crt.sh)", "Certificado y configuración TLS", "Dominios relacionados"] },
  forensics: { phase: "Fase 4.8", tools: ["exiftool"],
    features: ["Tipo real por firma (magic bytes)", "MD5, SHA1, SHA256", "Metadatos", "Análisis estático PE/ELF básico e indicadores", "Consulta del hash en VirusTotal (sin subir el archivo)", "Nunca se ejecuta el archivo"] },
  utilities: { phase: "Fase 4.9", tools: [],
    features: ["Hashes, Base64, hexadecimal", "Calculadora de subredes IPv4/IPv6", "DNS/WHOIS lookup", "Cabeceras HTTP y certificado SSL", "JWT, regex, contraseñas seguras", "Timestamps y analizador de URL"] },
};

export default function ModulePage({ item }: { item: NavItem }) {
  const info = MODULES[item.module ?? ""];
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/api/tools"), enabled: !!info?.tools.length });
  const Icon = item.icon;
  if (!info) return null;
  const related = (tools.data ?? []).filter((t) => info.tools.includes(t.id));
  return (
    <>
      <PageHeader title={item.label} icon={<Icon className="size-5" />} subtitle={`Módulo en desarrollo · ${info.phase}`} />
      <div className="mb-4 flex items-center gap-2 rounded-md border border-warn/30 bg-warn/5 p-3 text-sm text-warn">
        <Construction className="size-4" /> Este módulo todavía no está implementado. No se muestran controles hasta que funcionen de verdad.
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Qué incluirá"><ul className="list-inside list-disc space-y-1 text-sm text-muted">{info.features.map((f) => <li key={f}>{f}</li>)}</ul></Card>
        {info.tools.length > 0 && (
          <Card title="Herramientas de las que depende" actions={<Link to="/tools" className="text-xs text-accent hover:underline">Tool Manager →</Link>}>
            <ul className="space-y-2 text-sm">
              {related.map((t) => (
                <li key={t.id} className="flex items-center justify-between gap-2">
                  <span>{t.name} <span className="font-mono text-xs text-muted">{t.status.version ?? ""}</span></span>
                  <span className="flex items-center gap-3"><IntegrationBadge status={t.integration.status} /><StateBadge state={t.status.state} /></span>
                </li>
              ))}
            </ul>
          </Card>
        )}
      </div>
    </>
  );
}
