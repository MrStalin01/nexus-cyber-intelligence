# NEXUS CYBER INTELLIGENCE — Fase 1: investigación y arquitectura

Fecha: 14-12-2026 · Estado: **propuesta pendiente de aprobación** (no se ha escrito código de la plataforma todavía)

Este documento recoge el análisis real de los cuatro repositorios (clonados y revisados el 14-12-2026), la revisión de las herramientas adicionales, la arquitectura propuesta, la tabla de compatibilidad, el plan de integración, los riesgos y la lista de claves API.

---

## 1. Resumen ejecutivo

| Repositorio | Licencia | Estado real | Modo de integración recomendado |
|---|---|---|---|
| **L0p4Map** (HaxL0p4) | GPL-3.0-or-later | Activo (último commit 27-07-2026). App de escritorio PyQt6 + CLI `scan -o json` | **CLI** en su propio venv (proceso separado) + lanzador de su GUI nativa |
| **Shannon** (KeygraphHQ) | AGPL-3.0 (+ Apache-2.0/MIT de terceros) | Muy activo (02-12-2026). CLI Node + worker Docker + Temporal | **Servicio independiente vía su CLI** (`start`, `status --json`, `scans --json`) |
| **God's Eye View** (bilawalsidhu) | MIT (código). Datos con licencias propias, varias no comerciales | Muy activo (14-12-2026, PR #2397). Vite + Vue + Cesium | **Servicio independiente** (Node o Docker) gestionado por el Tool Manager y abierto en ventana propia. No admite iframe (envía `X-Frame-Options: DENY`) |
| **Radar de amenazas CTI 360** (kobasky17) | MIT | Subido el 11-12-2026 como un único `.rar`. **El archivo está dañado**: 17 de 368 ficheros no se pueden extraer | Servicio independiente (FastAPI :8360 + Next.js :3360) **tras reparar los 17 ficheros**, consumido por API REST desde el módulo CTI |

**Hallazgo crítico:** CTI 360 no arranca tal y como está publicado. Al extraer `CTI360-GitHub.rar` fallan 17 ficheros ("Attempted to read more data than was available"); quedan vacíos, entre ellos `services/correlation.py`, `cli.py`, `collectors/otx.py`, `collectors/github_advisories.py` y `frontend/src/server/settings/actions.ts`. Ejecuté su batería de pruebas y falla en la importación: `ImportError: cannot import name 'CorrelationService'`. Ver §2.4 para la propuesta.

---

## 2. Análisis de los cuatro repositorios

### 2.1 L0p4Map — https://github.com/HaxL0p4/L0p4Map

- **Código:** Python 3.11+. `core/scanner.py` (906 líneas: ARP con scapy, OUI local, resolución DNS/NetBIOS/mDNS, huella por TTL, sondeo de puertos, SNMP `sysDescr`, traceroute, inferencia de rol, `scan_network`, `scan_range`), `ui/app.py` (2.631 líneas, PyQt6 + QtWebEngine + vis-network), `__main__.py` (CLI).
- **Licencia:** GPL-3.0-or-later. **Implicación:** si importamos su código como librería dentro de NEXUS, NEXUS tendría que distribuirse bajo GPL. Ejecutarlo como **programa separado** (subproceso) es agregación y no impone la GPL al resto. → Se integra por CLI, sin copiar código.
- **Dependencias:** `scapy`, `requests`, `psutil`, `PyQt6`, `PyQt6-WebEngine`; binario `nmap`; libpcap/Npcap.
- **Ejecución:** `sudo l0p4map scan -t 192.168.1.0/24 -o json -f out.json` (CLI) o `sudo l0p4map` (GUI). El script `L0p4Map.sh` hace `git pull` automático al arrancar y relanza con `sudo -E`; **no lo usaremos** (autoactualización no controlada); invocaremos `__main__.py` directamente con el Python de su venv.
- **Requisitos:** root/Administrador (ARP y captura de paquetes).
- **Compatibilidad:** README declara Linux, Windows y macOS. **Comprobado en código:** la CLI usa `os.getuid()` en `_check_root()`, que **no existe en Windows** → la CLI `scan` falla en Windows con `AttributeError`. La GUI sí tiene ruta Windows. En Windows: NEXUS usará Nmap + su propio descubrimiento, y ofrecerá abrir la GUI de L0p4Map como app nativa. Se puede proponer un parche upstream (una línea) en lugar de modificar el original.
- **APIs/interfaces:** CLI con salida JSON/CSV; sin API HTTP. Funciones Python (no se importarán por licencia).
- **Integración:** CLI (Linux) + lanzador de GUI (Linux/Windows). No Docker (necesita L2 de la red real).
- **Conflictos:** PyQt6/QtWebEngine pesados → venv aislado `tools/l0p4map/venv`.
- **Mantenimiento/vulnerabilidades:** activo, un único autor. Riesgos: ejecución como root, `git pull` automático en su lanzador, flags `--no-sandbox` en QtWebEngine para la GUI.

### 2.2 Shannon — https://github.com/KeygraphHQ/shannon

- **Código:** monorepo TypeScript (pnpm + turbo): `apps/cli` (binario `shannon`), `apps/worker` (agentes sobre Temporal), plugins, informes de ejemplo.
- **Licencia:** **AGPL-3.0**. Implicación: no enlazar ni modificar su código dentro de NEXUS; invocarlo como herramienta externa sin modificar. Si se modificase y se ofreciese por red, habría que publicar las modificaciones.
- **Dependencias:** Node 22+ (para `npx @keygraph/shannon`), **Docker obligatorio** (worker + contenedor `temporalio/temporal:1.10.1` en 127.0.0.1:7233/8233), credenciales de un proveedor LLM (Anthropic, OpenAI, Bedrock, compatibles, u Ollama/vLLM/LM Studio locales).
- **Ejecución:** `npx @keygraph/shannon@latest setup` y `... start -u <url> -r <repo>`; `status [<workspace>] --json`, `scans --json`, `stop`, `reset`. Informes PDF/Markdown/JSON/SARIF en el workspace.
- **Modos:** explotación real (por defecto) o **solo análisis** (`exploit: "false"` en la configuración: hallazgos con confianza, sin explotar).
- **Requisitos especiales:** necesita **el código fuente** de la aplicación objetivo (white-box). Una ejecución completa dura ~1–1,5 h y genera coste de LLM. Su documentación prohíbe usarlo contra producción (crea usuarios, modifica datos).
- **Compatibilidad:** Linux y macOS nativos; **Windows solo vía WSL2 + Docker Desktop** (Git Bash/nativo no soportado).
- **Integración NEXUS:** adaptador CLI que (1) exige un proyecto con objetivo autorizado y la ruta del repositorio, (2) genera el fichero de configuración, **por defecto en modo solo análisis**; el modo explotación requiere confirmación explícita adicional y está bloqueado para objetivos marcados como producción, (3) sondea `status --json`, (4) importa SARIF/JSON a la base de datos de NEXUS. En Windows el adaptador ejecuta `wsl.exe -- npx ...`.
- **Mantenimiento:** muy activo; empresa detrás. Riesgos: coste LLM, inyección de prompts desde repos no confiables (lo advierten), salvaguardas cibernéticas del proveedor que pueden cortar el escaneo.

### 2.3 God's Eye View — https://github.com/bilawalsidhu/gods-eye-view

- **Código:** ~5.800 ficheros. Vue 3 + Pinia + **CesiumJS**, satellite.js, hls.js, Vite; el propio servidor de desarrollo Vite actúa de backend (proxys ADS-B, AIS, Overpass, etc.); servidor MCP opcional.
- **Licencia:** **MIT** para el código. **Los datos no**: OpenSky (no comercial), Google News RSS (personal no comercial), Open-Meteo gratuito (no comercial), S2 GhostMaps (CC BY-NC-SA), etc. (ver su `DATA_SOURCES.md`). Para uso personal/investigación es correcto; para uso comercial habría que desactivar capas.
- **Dependencias:** **Node 24.14+ (o 26.x)**; Node 25 no soportado. Docker opcional (`compose.yaml` publica solo en `127.0.0.1:4173`).
- **Ejecución:** `npm ci && npm run dev` → http://localhost:4173, o `docker compose up`.
- **Claves:** arranca sin claves (satélites, vuelos, sismos, cámaras, radio). Opcionales: Cesium ion, Google Maps, **AISStream (necesaria para barcos en vivo)**, OpenSky OAuth, OpenAI/Gemini (voz), Mapillary.
- **Compatibilidad:** Windows, Linux y macOS (Node nativo o Docker). Bajo Docker no hay MCP local ni voz OAuth.
- **Iframe:** **no viable sin modificarlo**: su servidor envía `X-Frame-Options: DENY` y `frame-ancestors 'none'` (hay pruebas en `src/tooling/viteBuild.test.mjs` que lo exigen). Quitarlo debilitaría su protección anti-clickjacking (sirve claves de proveedores), así que **no lo modificaré**.
- **Integración NEXUS:** servicio gestionado (instalar/actualizar/iniciar/detener/health/logs) y botón "Abrir God's Eye View" en ventana propia. Además, el módulo Geo de NEXUS tendrá su **propio mapa** (MapLibre GL, con proyección globo) para los datos de NEXUS: geolocalización de IPs investigadas, IOC por país, hosts escaneados. Opcional más adelante: consultar su servidor MCP.
- **Vulnerabilidades:** `npm audit --omit=dev` sobre su lockfile: 6 avisos (4 altos, 2 moderados) en `dompurify ≤3.4.18` y `@intlify/*`, con corrección disponible upstream. Lo vigilaremos en el Tool Manager (estado "actualización recomendada").

### 2.4 Radar de amenazas CTI 360 — https://github.com/kobasky17/Radar-de-amenazas-CTI-360-

- **Contenido del repo:** solo `README.md` y `CTI360-GitHub.rar` (2 commits del 11-12-2026, 23 minutos de diferencia).
- **Código (del rar):** backend FastAPI + worker APScheduler + SQLAlchemy/Alembic + SQLite WAL (`127.0.0.1:8360`); frontend Next.js 15 + React 19 + Tailwind 4 (`:3360`). Recolectores: RSS (~60 fuentes), CISA KEV, NVD, abuse.ch (ThreatFox/URLhaus/MalwareBazaar), MITRE ATT&CK STIX, GitHub Advisories, OTX. Deduplicación, clasificación por reglas, priorización 0–100, alertas, mapa de amenazas, informes diarios, Research Lab, IA opcional con Anthropic.
- **Licencia:** MIT (banderas Twemoji CC-BY 4.0).
- **API:** REST documentada en `API_DOCUMENTATION.md` (`/api/overview`, `/api/overview/radar`, `/api/events`, `/api/alerts`, `/api/sources`, `/api/reports`, `/api/research`, `/api/jobs/*`, …) con token `X-CTI-Token`.
- **Compatibilidad:** documentado solo para Windows (`setup.bat`, `start.bat`), pero el código es Python + Node portable → en Linux se puede lanzar con `uvicorn` y `pnpm` (scripts de NEXUS equivalentes, sin tocar los suyos).
- **Estado: roto.** 17 ficheros truncados en el rar (lista completa en el anexo A). Pruebas ejecutadas: `pytest` → error de importación en `CorrelationService`. La API no arranca porque `services/events.py` importa la correlación.
- **Propuesta:** (a) pedir al autor (o a ti, si tienes una copia completa) el archivo íntegro; mientras tanto (b) mantener el original intacto en `vendor/` y aplicar un **parche separado y documentado** (`integrations/cti360/patches/`) que reconstruya los 17 ficheros a partir de la documentación (`ARCHITECTURE.md`, `API_DOCUMENTATION.md`) y de cómo los usan las pruebas, permitido por la licencia MIT. Hasta que el parche pase su propia batería de pruebas, CTI 360 aparecerá en NEXUS como **"no disponible: paquete original incompleto"**. El módulo Threat Intelligence de NEXUS funcionará igualmente con sus propios conectores (abuse.ch, OTX, VirusTotal, AbuseIPDB, MISP, OpenCTI, ATT&CK).

---

## 3. Herramientas adicionales (revisión)

Leyenda: ✅ nativo · 🐳 recomendado por Docker · ⚠️ con limitaciones · ❌ no soportado · 🔑 necesita clave

| Herramienta | Licencia | Kali | Debian/Ubuntu | Windows 10/11 | Instalación gestionada | Integración NEXUS | Clave |
|---|---|---|---|---|---|---|---|
| Nmap | NPSL (Nmap Public Source License) | ✅ apt | ✅ apt | ✅ winget/instalador + Npcap | apt / winget | CLI, salida XML (`-oX`) parseada | – |
| L0p4Map | GPL-3.0 | ✅ | ✅ | ⚠️ solo GUI (CLI usa `os.getuid`) | git clone + venv propio | CLI JSON + lanzador GUI | – |
| RustScan | GPL-3.0 | ✅ apt/binario | ✅ .deb/binario | ⚠️ binario poco probado → 🐳 | release binario / Docker | CLI (greppable) → pasa puertos a Nmap | – |
| ARP discovery | – | ✅ (scapy/nmap -sn) | ✅ | ⚠️ requiere Npcap + admin | – | integrado en backend (scapy) | – |
| SpiderFoot | MIT | ✅ apt | ✅ venv | ⚠️ → 🐳 | Docker / venv | servicio web propio + su API REST/CLI JSON | 🔑 opcional (muchos módulos) |
| theHarvester | GPL-2.0 | ✅ apt | ✅ venv (Python ≥3.12) | ⚠️ → 🐳 | venv propio / Docker | CLI con salida JSON | 🔑 opcional |
| Sherlock | MIT | ✅ apt/pipx | ✅ pipx | ✅ pipx | pipx/venv | CLI (CSV/JSON) | – |
| Recon-ng | GPL-3.0 | ✅ apt | ✅ venv | ⚠️ → 🐳 | apt / Docker | CLI con scripts de recursos (`-r`) y exportación | 🔑 por módulo |
| OWASP Amass | Apache-2.0 | ✅ apt | ✅ binario | ✅ binario | release Go | CLI (`enum -passive` por defecto) | 🔑 opcional |
| Subfinder | MIT | ✅ apt | ✅ binario | ✅ binario | release Go | CLI `-oJ` | 🔑 opcional |
| Maltego | Propietaria | ✅ (CE requiere cuenta) | ✅ .deb | ✅ | **no gestionada** | solo **lanzador** + exportación de grafos NEXUS a CSV/GraphML importable. No hay API abierta en la edición gratuita | cuenta Maltego |
| Photon | GPL-3.0 | ✅ | ✅ venv | ✅ venv | git + venv propio | CLI (salida JSON en directorio) — crawler, solo objetivos autorizados | – |
| OSINT Framework | MIT | ✅ | ✅ | ✅ | datos incluidos | árbol navegable dentro de NEXUS a partir de su `arf.json` (enlaces externos, no ejecución) | – |
| OWASP ZAP | Apache-2.0 | ✅ apt | ✅ snap/Docker | ✅ instalador/🐳 | Docker (`zaproxy/zap-stable`, solo 127.0.0.1) | **API REST** (spider + escaneo pasivo por defecto; activo solo con autorización) | API key local generada |
| Nikto | GPL-2.0 | ✅ apt | ✅ apt | ⚠️ Perl → 🐳 | apt / Docker | CLI `-Format json` | – |
| Nuclei | MIT | ✅ apt | ✅ binario | ✅ binario | release Go | CLI `-jsonl`; por defecto se excluyen plantillas `intrusive/dos/fuzz` | – |
| Shannon | AGPL-3.0 | ✅ (Docker) | ✅ (Docker) | ⚠️ WSL2 + Docker Desktop | npx | CLI + JSON/SARIF | 🔑 LLM obligatoria |
| God's Eye View | MIT (+datos) | ✅ Node 24 / 🐳 | ✅ | ✅ | git + npm ci / Docker | servicio independiente + enlace | 🔑 opcional (barcos: AISStream) |
| CTI 360 | MIT | ⚠️ tras parche | ⚠️ tras parche | ⚠️ tras parche | git + venv + pnpm | servicio REST independiente | 🔑 opcional |
| OpenCTI | Apache-2.0 | 🐳 | 🐳 | 🐳 (≥16 GB RAM) | **externo** (no se instala por defecto: Elasticsearch, Redis, RabbitMQ, MinIO) | API GraphQL de una instancia existente | 🔑 token |
| MISP | AGPL-3.0 | 🐳 | 🐳 | 🐳 | **externo** | API REST (PyMISP) de una instancia existente | 🔑 auth key |
| MITRE ATT&CK | Términos de uso MITRE (uso libre con atribución) | ✅ | ✅ | ✅ | descarga del bundle STIX | ingesta local de técnicas/grupos/software | – |
| Utilidades DNS (dnspython), WHOIS/RDAP, TLS | BSD/MIT (librerías Python) | ✅ | ✅ | ✅ | dentro del backend | nativo | – |

Proveedores de inteligencia (HTTP, siempre opcionales): IPinfo, AbuseIPDB, VirusTotal, Shodan, Censys, abuse.ch, AlienVault OTX, NVD, crt.sh (Certificate Transparency, sin clave), RDAP (sin clave). Geolocalización offline por defecto: **DB-IP Lite** (CC BY 4.0, sin registro), con MaxMind GeoLite2 o IPinfo Lite como alternativas si se configura su clave.

---

## 4. Arquitectura propuesta

Arquitectura **web local** (todo en 127.0.0.1 por defecto), backend independiente, adaptadores por herramienta y servicios Docker solo donde aportan.

```
 Navegador (React SPA)  ──HTTPS/HTTP 127.0.0.1──►  NEXUS API (FastAPI, :8700)
        ▲   WebSocket (progreso de tareas, logs)          │
        │                                                  ├─ Auth (Argon2id, sesiones, CSRF, roles)
        │                                                  ├─ Scope Guard (objetivos autorizados, límites)
        │                                                  ├─ Tool Registry + Adaptadores
        │                                                  ├─ Job Queue persistente + Process Supervisor
        │                                                  ├─ Providers (IPinfo, AbuseIPDB, VT, Shodan, …)
        │                                                  ├─ Reports (HTML/PDF/JSON/CSV)
        │                                                  └─ Secret Store (claves API cifradas)
        │                                                          │
        │                       ┌──────────────────────────────────┼─────────────────────────────┐
        │                       ▼                                  ▼                             ▼
        │            Herramientas nativas              Servicios Docker opcionales      Servicios independientes
        │            (nmap, amass, nuclei,             (ZAP, SpiderFoot, Nikto,          (God's Eye View :4173,
        │             subfinder, sherlock…            RustScan, Recon-ng en Windows)     CTI 360 :8360/:3360,
        │             cada una con su venv/binario)                                        Shannon CLI + Temporal)
        │                                                          │
        └──────────────────────── SQLite (WAL) data/nexus.db  ·  PostgreSQL opcional ──────┘
```

### 4.1 Decisiones clave

1. **Backend Python 3.11+ / FastAPI** con REST + WebSockets. SQLAlchemy 2 + Alembic (migraciones), SQLite WAL por defecto, PostgreSQL con solo cambiar `NEXUS_DATABASE_URL`.
2. **Cola de trabajos propia y persistente** (tabla `jobs` + pool de workers asyncio + `asyncio.create_subprocess_exec`). Motivo: Celery no soporta Windows oficialmente y Redis añade otro servicio. Los trabajos sobreviven a reinicios (se marcan como interrumpidos), tienen cancelación, timeout, límite de concurrencia por herramienta y streaming de salida por WebSocket.
3. **Adaptadores**: cada herramienta = un manifiesto YAML (nombre, descripción, categoría, licencia, SO, métodos de instalación por SO, dependencias, documentación, claves) + una clase Python con la interfaz común:
   `detect() · version() · health() · install_plan() · install() · update() · uninstall() · actions() · build_command(action, params) · parse(output) · start()/stop()/logs()` (para servicios).
   Las acciones son **plantillas cerradas**: el frontend solo envía `tool_id`, `action_id` y parámetros tipados (validados con Pydantic: IPs, CIDR, dominios, URLs, puertos, enumeraciones). El backend construye la lista de argumentos, **nunca usa `shell=True`** ni concatena cadenas, y comprueba el binario contra la ruta registrada.
4. **Aislamiento de dependencias**: cada herramienta Python en su venv `tools/<id>/venv`; binarios Go en `tools/<id>/bin`; las difíciles en Windows, por Docker. El backend nunca comparte entorno con las herramientas.
5. **Scope Guard (autorización de objetivos)**: todo análisis activo (Nmap, L0p4Map, RustScan, ZAP activo, Nikto, Nuclei, Photon, Shannon) exige un **proyecto** con objetivos autorizados (CIDR, hosts, dominios, URLs) y una declaración de autorización registrada (quién, cuándo, texto). Por defecto solo se permiten redes privadas RFC 1918 sin configuración extra; los objetivos públicos requieren añadirlos explícitamente al alcance. Se bloquean comodines amplios (p. ej. `/8` públicos), se aplican límites de velocidad (`--max-rate`, hilos, `-T` máximo) y de concurrencia, y todo queda en el log de auditoría. Las consultas pasivas (WHOIS, DNS, proveedores de reputación, CT) no exigen alcance.
6. **Frontend**: React 19 + TypeScript + Vite + Tailwind CSS 4 + componentes estilo shadcn/ui (Radix), TanStack Query y TanStack Table (tablas con filtros), React Router, **Apache ECharts** (gráficos), **MapLibre GL** (mapas 2D y globo), **Cytoscape.js** (grafos OSINT y topología de red), Lucide (iconos). Tema oscuro SOC (negro/gris/azul con acentos cian/verde).
7. **Seguridad de la plataforma**: Argon2id (`argon2-cffi`), sesiones con cookie `HttpOnly`+`SameSite=Strict` y token CSRF, roles (admin/analista/lector), bloqueo por intentos fallidos, claves API cifradas con Fernet (clave maestra en el keyring del SO; fallback a fichero con permisos 600), cabeceras de seguridad (CSP estricta), límites de subida de archivos y almacenamiento fuera del webroot con nombres aleatorios, rate limiting, log de auditoría inmutable (append-only) y bind a `127.0.0.1`. Exponer en LAN requiere un ajuste explícito y HTTPS.
8. **Informes**: Jinja2 → HTML; PDF con **WeasyPrint en Linux** y fallback **xhtml2pdf** (puro Python) en Windows, donde WeasyPrint necesita GTK; JSON y CSV. Incluyen fecha, herramienta, versión, parámetros exactos, resultados, fuentes, fecha de los datos y nivel de confianza.
9. **Docker Compose**: `nexus-api` + `nexus-web` (nginx sirviendo la SPA) y perfiles opcionales `zap`, `spiderfoot`, `nikto`, `rustscan`, `recon-ng`, `gev`. **Aviso:** el escaneo de red local (ARP/L2) no funciona desde Docker Desktop en Windows/macOS; para Network Scanner se recomienda la instalación nativa del backend.
10. **Actualizaciones**: `nexus update` (git pull de la plataforma + migraciones) y actualización por herramienta desde el Tool Manager, siempre mostrando el plan y pidiendo confirmación.

### 4.2 Estructura de carpetas

```
nexus-cyber-intelligence/
├─ backend/
│  ├─ pyproject.toml
│  ├─ alembic/                     migraciones
│  ├─ nexus/
│  │  ├─ main.py                   app FastAPI
│  │  ├─ config.py                 settings (variables de entorno)
│  │  ├─ core/                     seguridad, auth, audit, secrets, scope_guard, ratelimit
│  │  ├─ db/                       modelos y sesión
│  │  ├─ jobs/                     cola, supervisor de procesos, websockets
│  │  ├─ tools/
│  │  │  ├─ base.py                interfaz común del adaptador
│  │  │  ├─ registry.py
│  │  │  ├─ installers/            apt, winget, go-release, venv, docker, git
│  │  │  └─ adapters/              nmap/, l0p4map/, rustscan/, amass/, subfinder/, theharvester/,
│  │  │                            sherlock/, spiderfoot/, reconng/, photon/, zap/, nikto/, nuclei/,
│  │  │                            shannon/, godseyeview/, cti360/, maltego/   (manifest.yaml + adapter.py)
│  │  ├─ providers/                ipinfo, abuseipdb, virustotal, shodan, censys, otx, abusech,
│  │  │                            misp, opencti, attack, crtsh, rdap, geoip_local
│  │  ├─ modules/                  dashboard, osint, ipintel, network, websec, cti, geo, dns,
│  │  │                            forensics, utilities, reports, projects, settings (routers + servicios)
│  │  └─ reports/                  plantillas Jinja2 y exportadores
│  └─ tests/
├─ frontend/
│  ├─ package.json · vite.config.ts · tailwind
│  └─ src/  app/ · components/ · features/<módulo>/ · lib/api · lib/ws · styles/
├─ integrations/
│  └─ cti360/patches/              parche documentado para los ficheros dañados
├─ tools/                          (gitignored) instalaciones gestionadas: venvs, binarios, clones
├─ data/                           (gitignored) nexus.db, evidencias, informes, geoip
├─ docker/                         Dockerfiles y compose de perfiles
├─ docker-compose.yml
├─ scripts/
│  ├─ install-kali.sh · install-debian.sh
│  ├─ install-windows.ps1
│  ├─ start.sh · start.ps1 · update.sh · update.ps1
├─ docs/
│  ├─ FASE1_ARQUITECTURA.md · PROGRESS.md · TOOLS.md · API.md
│  ├─ API_KEYS.md · TROUBLESHOOTING.md · SECURITY.md
├─ .env.example
└─ README.md
```

---

## 5. Plan de integración (orden de la Fase 4)

| # | Integración | Qué se implementa | Requisito para probar |
|---|---|---|---|
| 1 | Nmap + L0p4Map | perfiles cerrados (ping sweep, top-ports, servicios/versiones, SO), parser XML, histórico, diff entre escaneos, topología Cytoscape; L0p4Map CLI JSON en Linux y lanzador de GUI | nmap instalado; red propia |
| 2 | IP Intelligence | DB-IP local (sin clave) + rDNS + RDAP/ASN; proveedores intercambiables IPinfo/AbuseIPDB/VT/Shodan/Censys con caché, fuente y fecha por dato; mapa con radio de incertidumbre ("aproximado") | claves opcionales |
| 3 | OSINT | Sherlock, theHarvester, Amass (pasivo), SpiderFoot (API), Recon-ng, Photon; metadatos de archivos (exiftool/hachoir); grafo de entidades; OSINT Framework navegable; exportación para Maltego | herramientas instaladas desde el Tool Manager |
| 4 | DNS & Domains | dnspython (A/AAAA/MX/TXT/NS/SOA/CAA), WHOIS+RDAP, crt.sh, Subfinder/Amass, TLS (cadena, caducidad, protocolos), dominios relacionados | – |
| 5 | Threat Intelligence | repositorio local de IOC (tipos, etiquetas, TLP, confianza, relaciones, histórico), abuse.ch, OTX, VT, AbuseIPDB, ATT&CK local, MISP/OpenCTI si hay instancia, CTI 360 vía API cuando esté reparado; mapa y gráficos | claves opcionales |
| 6 | Web Security + Shannon | cabeceras, TLS, tecnologías, ZAP (pasivo/spider; activo con autorización), Nikto, Nuclei (sin plantillas intrusivas por defecto), Shannon (solo análisis por defecto); criticidad normalizada | Docker para ZAP/Shannon |
| 7 | God's Eye View | instalación/actualización/arranque/parada/health/logs; enlace; mapa Geo propio con datos de NEXUS | Node 24 o Docker |
| 8 | Forensics | tipo real (magic bytes), MD5/SHA1/SHA256, metadatos, PE/ELF básico (pefile/lief), strings e indicadores (URLs, IPs, claves), YARA opcional, consulta VT por hash (sin subir el archivo salvo confirmación); nunca ejecuta el archivo | – |
| 9 | Utilidades | las 14 utilidades, la mayoría en el navegador (sin red); DNS/WHOIS/cabeceras/certificado vía backend | – |

---

## 6. Dependencias principales

- **Backend:** fastapi, uvicorn, pydantic v2, sqlalchemy 2, alembic, aiosqlite (asyncpg opcional), httpx, argon2-cffi, cryptography, keyring, python-multipart, dnspython, ipwhois (RDAP), python-whois, cryptography/ssl, scapy (ARP), psutil, jinja2, weasyprint/xhtml2pdf, pefile, python-magic/puremagic, exifread/hachoir, PyYAML, pytest.
- **Frontend:** react, react-dom, react-router, @tanstack/react-query, @tanstack/react-table, tailwindcss, radix-ui, lucide-react, echarts, maplibre-gl, cytoscape, zod, vitest, playwright (e2e).
- **Sistema:** Python 3.11–3.13, Node 22 LTS para NEXUS (God's Eye View requiere Node 24, que se gestiona aparte o se ejecuta en Docker), Git, Docker opcional, nmap + Npcap (Windows).

---

## 7. Riesgos técnicos

| Riesgo | Impacto | Mitigación |
|---|---|---|
| CTI 360 publicado incompleto | Alto: no arranca | Parche documentado y aislado; marcar como no disponible hasta que pase sus pruebas; pedir el archivo íntegro |
| Privilegios root/Admin para ARP, SYN y OS detection | Alto (seguridad) | Backend sin root; en Linux, `setcap cap_net_raw,cap_net_admin+eip` sobre nmap gestionado o regla sudoers limitada a binarios concretos; en Windows, un servicio auxiliar elevado opcional; sin privilegios se usa connect scan y se indica |
| L0p4Map CLI no funciona en Windows | Medio | Nmap + scapy propio en Windows; GUI L0p4Map como lanzador; proponer parche upstream |
| Escaneo L2 imposible desde Docker Desktop | Medio | Network Scanner en modo nativo; documentado |
| Licencias GPL/AGPL | Medio (legal) | Integración solo por proceso/servicio separado, sin copiar código; avisos en `THIRD_PARTY_NOTICES.md` |
| God's Eye View no embebible | Bajo | Ventana propia + mapa Geo propio |
| Datos GEV con licencias no comerciales | Bajo/medio | Documentado; uso personal/investigación |
| Shannon: coste LLM, 1–1,5 h, efectos destructivos en modo explotación | Alto | Solo análisis por defecto, doble confirmación, bloqueo en objetivos marcados como producción, estimación de coste visible |
| Herramientas con Windows deficiente (Nikto, Recon-ng, theHarvester, SpiderFoot, RustScan) | Medio | Perfil Docker en Windows; estado "requiere Docker" en el Tool Manager |
| Versiones y formatos de salida cambiantes de las CLIs | Medio | Parsers con versión mínima comprobada, pruebas con salidas grabadas reales, error visible si el formato no coincide (nunca resultados inventados) |
| Cuotas y términos de APIs externas | Bajo | Caché por proveedor, límite de peticiones, fuente y fecha visibles |
| Dependencias con CVEs (p. ej. 6 avisos npm en GEV) | Medio | Comprobación de actualizaciones y auditoría en el Tool Manager; `pip-audit`/`npm audit` en CI |
| Alcance del proyecto muy grande | Alto (plazo) | Fases con entregables verificables; documento `PROGRESS.md` para continuar entre sesiones |

---

## 8. Funcionalidades que necesitan claves API

| Servicio | Necesaria para | ¿Obligatoria? | Plan gratuito |
|---|---|---|---|
| IPinfo | geolocalización/ASN/privacidad precisos | No (DB-IP local por defecto) | Sí (Lite) |
| AbuseIPDB | reputación e informes de abuso de IP | No | Sí |
| VirusTotal | reputación IP/dominio/URL/hash | No | Sí (4 req/min) |
| Shodan | puertos/servicios expuestos públicos | No | Limitado |
| Censys | hosts/certificados | No | Limitado |
| abuse.ch Auth-Key | ThreatFox, URLhaus, MalwareBazaar | No (recomendada) | Sí |
| AlienVault OTX | pulsos de amenazas | No | Sí |
| NVD | más cuota de consultas CVE | No | Sí |
| MISP | consulta/sincronización de IOC | Solo si usas MISP | Instancia propia |
| OpenCTI | consulta de IOC/entidades | Solo si usas OpenCTI | Instancia propia |
| Proveedor LLM (Anthropic/OpenAI/…) u Ollama local | **Shannon** | **Sí, para Shannon** | Según proveedor |
| Anthropic | IA opcional de CTI 360 | No | De pago |
| SpiderFoot / theHarvester / Amass / Subfinder / Recon-ng | módulos extra de fuentes (Hunter, SecurityTrails, etc.) | No | Varía |
| AISStream | barcos en vivo en God's Eye View | Solo para barcos | Sí |
| Cesium ion / Google Maps | 3D fotorrealista en GEV | No | Sí / medido |
| OpenSky | más cuota de vuelos en GEV | No | Sí |
| GitHub token | más cuota para CTI 360 / actualizaciones | No | Sí |

Todas se introducirán en **Settings**, se guardarán cifradas y tendrán botón **"Probar"** que hace una llamada mínima real al proveedor y muestra el resultado.

---

## 9. Limitaciones que conviene saber desde ya

- **Maltego** es propietario y su edición gratuita no ofrece API: se integrará como lanzador y mediante exportación de grafos NEXUS importables, no como herramienta ejecutada por NEXUS.
- **OpenCTI y MISP** son plataformas pesadas: NEXUS se conecta a una instancia existente; no las instalará por defecto (OpenCTI pide ≥16 GB de RAM).
- **Análisis dinámico de malware** queda fuera de esta versión; solo análisis estático, sin ejecutar archivos. Si se añade, será en un sandbox aislado (VM/contenedor sin red).
- **Geolocalización IP** siempre se mostrará como aproximada, con radio de precisión cuando la fuente lo dé.

---

## Anexo A — Ficheros dañados en `CTI360-GitHub.rar`

```
.gitignore
backup.bat
frontend/README.md
backend/alembic/versions/d0e1f2a3b4c5_community_drop_content.py
backend/src/cti360/cli.py
backend/src/cti360/collectors/github_advisories.py
backend/src/cti360/collectors/otx.py
backend/src/cti360/services/correlation.py
frontend/src/app/api/events/[id]/preview/route.ts
frontend/src/app/not-found.tsx
frontend/src/components/common/pending-module.tsx
frontend/src/components/common/stat-tile.tsx
frontend/src/components/research/research-form.tsx
frontend/src/server/jobs/actions.ts
frontend/src/server/radar/queries.ts
frontend/src/server/settings/actions.ts
scripts/windows/allow-lan.bat
```
Comprobado con `unar 1.10.1` ("351 passed, 17 failed") y con `pytest` del propio backend (error de importación).
