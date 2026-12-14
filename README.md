# NEXUS Cyber Intelligence

Plataforma local de ciberseguridad que reúne OSINT, IP intelligence, escaneo de redes autorizado, auditoría web,
threat intelligence, GEOINT y análisis forense en un único dashboard con estética SOC.

> **Uso responsable.** Todas las funciones de reconocimiento activo, escaneo y auditoría están limitadas por diseño a
> objetivos autorizados dentro de un proyecto. Úsala sólo sobre sistemas propios o con autorización expresa.

**Estado:** Fase 3 (interfaz principal) completada. Ver [docs/PROGRESS.md](docs/PROGRESS.md) para el estado exacto y lo
que falta. Plataforma objetivo prioritaria: **Kali Linux, Debian y Ubuntu**.

## Qué funciona hoy

| Área | Estado |
|---|---|
| Backend FastAPI + SQLite (WAL) con migraciones Alembic | ✅ |
| Autenticación local (Argon2id, sesiones HttpOnly, CSRF, roles, bloqueo por intentos) | ✅ |
| Claves API cifradas (Fernet) con prueba real por proveedor | ✅ (IPinfo, AbuseIPDB, VirusTotal, Shodan, abuse.ch, OTX, NVD, GitHub) |
| Cola de trabajos persistente, supervisor de procesos sin shell, límites y cancelación, WebSocket | ✅ |
| Tool Manager: 19 herramientas con detección real de instalación, versión y privilegios | ✅ |
| Instalación / actualización / desinstalación desde la UI con plan visible y confirmación | ✅ (apt requiere `scripts/setup-pkg-helper.sh`, ver [docs/TOOLS.md](docs/TOOLS.md)) |
| Servicios locales (SpiderFoot, ZAP, God's Eye View): iniciar, detener, abrir, logs | ✅ |
| Dashboard: gráficos de actividad, historial de trabajos filtrable, actividad de auditoría | ✅ |
| Scope Guard: proyectos con objetivos autorizados, límites de rango, auditoría de denegaciones | ✅ |
| Network Scanner: Nmap (4 perfiles), RustScan, L0p4Map e importación de resultados; hosts, puertos, topología lógica, comparación e historial | ✅ |
| Interfaz: login, Dashboard, Tool Manager, Settings (claves, usuarios, auditoría), proyectos y alcance | ✅ |
| IP Intelligence: RDAP, IPinfo, Shodan InternetDB, Tor, AbuseIPDB, VirusTotal, OTX; mapa offline; caché e historial | ✅ |
| DNS & Domains: registros, SPF/DMARC/CAA, DNSSEC, RDAP, crt.sh, certificado TLS, Subfinder | ✅ |
| OSINT: Sherlock, theHarvester (pasivo), Photon (con alcance), SpiderFoot y OSINT Framework como servicios locales | ✅ (Recon-ng, Amass, grafo de relaciones: pendientes) |
| Threat Intelligence: IOC en abuse.ch (ThreatFox, URLhaus, MalwareBazaar), OTX, VirusTotal, AbuseIPDB, MISP y OpenCTI propios; MITRE ATT&CK local | ✅ |
| Web Security: Nuclei (sin plantillas intrusivas), Nikto, OWASP ZAP (spider/pasivo; activo con confirmación) y Shannon (análisis; explotación con doble confirmación) | ✅ |
| Geo Intelligence: God's Eye View como servicio local (con comprobación de Node y claves de Ajustes) y mapa propio de IP investigadas e IOC por país | ✅ |
| File Forensics: tipo real, hashes, ExifTool, PE/ELF, indicadores y reputación del hash; el fichero nunca se ejecuta y se borra tras el análisis | ✅ |
| Utilities: hashes, Base64/hex, subredes IPv4/IPv6, DNS, cabeceras HTTP y TLS, JWT, regex, contraseñas, timestamps, analizador de URL | ✅ |
| Informes PDF/HTML/JSON/CSV | ⏳ Fase 5 |

## Instalación (Kali / Debian / Ubuntu)

```bash
git clone https://github.com/MrStalin01/nexus-cyber-intelligence.git
cd nexus-cyber-intelligence
./scripts/install-linux.sh        # muestra lo que instala y pide confirmación
./scripts/start.sh                # http://127.0.0.1:8700
```

La primera vez que abras la web se te pedirá crear el usuario administrador (mínimo 12 caracteres).

Requisitos: Python 3.11+, Node.js 20.19+ o 22.12+ para compilar la interfaz (si no lo tienes y hay Docker, el
instalador compila dentro de un contenedor `node:22-slim`), y `nmap`.

### Con Docker

```bash
cp .env.example .env
docker compose up -d --build      # http://127.0.0.1:8700
```

El contenedor usa `network_mode: host` para que Nmap vea tu red real, pero NEXUS sigue escuchando sólo en
`127.0.0.1`. Los datos quedan en `./data`.

### Desarrollo

```bash
./scripts/dev.sh                  # API con recarga en :8700 + Vite en http://127.0.0.1:5173
cd backend && .venv/bin/python -m pytest
cd frontend && npm test && npm run typecheck
```

## Estructura

```
backend/      API FastAPI (nexus/): core (auth, scope, secretos, auditoría), db, jobs, tools (adaptadores), providers, api
frontend/     React 19 + TypeScript + Vite + Tailwind 4
scripts/      install-linux.sh, start.sh, dev.sh, update.sh, setup-pkg-helper.sh, nexus-pkg-helper
docs/         arquitectura (Fase 1), progreso, API, seguridad, resolución de problemas
data/         (no versionado) base de datos, logs, resultados de trabajos, master.key
tools/        (no versionado) herramientas instaladas por NEXUS
```

## Seguridad de la plataforma

- Escucha sólo en `127.0.0.1`; exponerla en la red exige `NEXUS_ALLOW_LAN=true`.
- El frontend nunca envía comandos: sólo herramienta, acción y parámetros tipados; el backend construye la lista de
  argumentos sin shell y con `--` antes del objetivo.
- Los procesos se ejecutan en su propio grupo, con límite de memoria, tiempo máximo y tamaño de salida, y sin
  heredar las variables `NEXUS_*`.
- Claves API cifradas con una clave maestra fuera de la base de datos (`data/master.key`, permisos 600).
- Cabeceras CSP estrictas, `X-Frame-Options: DENY`, cookies `SameSite=Strict`, protección CSWSH en WebSockets.

Más detalle en [docs/SECURITY.md](docs/SECURITY.md).

## Documentación

- [docs/FASE1_ARQUITECTURA.md](docs/FASE1_ARQUITECTURA.md): análisis de los 4 repositorios, compatibilidad, arquitectura, riesgos y claves API.
- [docs/PROGRESS.md](docs/PROGRESS.md): estado exacto del proyecto para retomarlo en otra sesión.
- [docs/TOOLS.md](docs/TOOLS.md): instalación gestionada, helper de paquetes y servicios.
- [docs/API.md](docs/API.md): endpoints (la referencia interactiva está en `/api/docs`).
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md): problemas habituales.

## Licencia

Código de NEXUS: MIT. Las herramientas integradas conservan sus propias licencias (GPL, AGPL, Apache, MIT, NPSL,
propietarias) y se ejecutan como programas independientes, sin incorporar su código. Ver la tabla de la Fase 1.
