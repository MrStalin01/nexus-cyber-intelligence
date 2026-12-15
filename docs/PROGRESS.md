# NEXUS — Documento de progreso

Última actualización: 14-12-2026 · Rama de trabajo: `fase-4-integraciones`

Este documento permite retomar el proyecto en otra sesión: qué está hecho, cómo comprobarlo y qué sigue.

## Decisiones tomadas
| Fecha | Decisión | Origen |
|---|---|---|
| 14-12-2026 | Repositorio privado `MrStalin01/nexus-cyber-intelligence` | Usuario |
| 14-12-2026 | **Linux primero** (Kali/Debian/Ubuntu). Windows pasa a segundo plano | Usuario («que sea para Linux si facilita el trabajo») |
| 14-12-2026 | Arquitectura de `FASE1_ARQUITECTURA.md`: FastAPI + React/Vite, cola propia, adaptadores YAML+Python, Scope Guard | Propuesta Fase 1 |
| 14-12-2026 | Integración de herramientas GPL/AGPL sólo como procesos separados | Licencias |
| 14-12-2026 | Licencia del código de NEXUS: MIT (modificable por el propietario) | Propuesta |

## Estado por fase
- **Fase 1 — Investigación y arquitectura:** ✅ completada (`FASE1_ARQUITECTURA.md`).
- **Fase 2 — Infraestructura:** ✅ completada (fusionada en `main`, PR #1).
- **Fase 3 — Interfaz principal:** ✅ completada (fusionada en `main`, PR #2).
- **Fase 4 — Integraciones:** ⏳ en curso. 4.1 Network Scanner ✅ · 4.2 IP Intelligence ✅ · 4.3 OSINT ✅ · 4.4 DNS & Domains ✅ · 4.5 Threat Intelligence ✅ · 4.6 Web Security ✅ · 4.7 Geo Intelligence ✅ · 4.8 File Forensics ✅ · 4.9 Utilities ✅. Pendiente de revisión del usuario (PR #3).
- **Fases 5 y 6:** no iniciadas.

## Fase 2: qué hay implementado
Backend (`backend/nexus/`):
- `config.py`: variables `NEXUS_*`, bind sólo loopback salvo `NEXUS_ALLOW_LAN`.
- `db/`: modelos (users, user_sessions, audit_log, api_secrets, projects, authorized_targets, jobs, tool_config), migración Alembic `0001`.
- `core/security.py` (Argon2id, política), `core/auth.py` (sesiones, CSRF, roles), `core/secrets_store.py` (Fernet), `core/audit.py`, `core/scope.py` (Scope Guard).
- `jobs/manager.py` (cola persistente + supervisor de procesos), `jobs/hub.py` (eventos WebSocket).
- `tools/base.py`, `tools/service.py`, `tools/registry.py`; 19 manifiestos en `tools/adapters/*/manifest.yaml`; adaptadores con código: `nmap` (4 perfiles + parser XML), `shannon` (detección de requisitos).
- `providers/catalog.py`: 15 proveedores; prueba real en 8.
- `api/*_routes.py`, `main.py`, `cli.py` (`nexus serve|migrate|reset-password|tools`).

Frontend (`frontend/src/`): login/configuración inicial, layout con las 13 secciones, Dashboard (estado real), Tool Manager (estado real, detalle, ruta personalizada), Settings (claves API, cuenta, usuarios, auditoría), Reports (proyectos y alcance), páginas de módulos pendientes sin controles falsos.

Infraestructura: `Dockerfile`, `docker-compose.yml` (host network, bind loopback), `.env.example`, `scripts/install-linux.sh`, `start.sh`, `dev.sh`, `update.sh`.

## Fase 3: qué hay implementado
Backend:
- `tools/installer.py`: planes de instalación/actualización/desinstalación (apt vía helper, venv-git, venv-pip, git, npm-git, docker) con huella `plan_id`; pasos internos sin shell; borrado limitado a `tools/`.
- `jobs/manager.py`: trabajos de instalación (`install|update|uninstall`) que recalculan y verifican el plan, log por pasos, tabla `managed_installs` (migración `0002`).
- `tools/services.py`: ServiceManager (inicio/parada por grupo de procesos, logs, clave ZAP).
- API: `GET /api/tools/{id}/plan`, `POST /api/tools/{id}/manage`, `POST /api/tools/{id}/service/{start|stop}`, `GET /api/tools/{id}/service/logs`, `GET /api/system/activity`, `GET /api/system/logs`.
- `scripts/nexus-pkg-helper` + `scripts/setup-pkg-helper.sh`; `nexus pkg-allowlist`.

Frontend:
- `components/Modal.tsx`, `components/JobViewer.tsx` (progreso y log en vivo por WebSocket, cancelar).
- `components/Charts.tsx` (barras apiladas por estado y barras horizontales, SVG propio, leyenda + tooltip).
- `components/DataTable.tsx` (búsqueda, filtros, orden, paginación).
- Tool Manager: plan → confirmación → trabajo en vivo; control de servicios con logs.
- Dashboard: trabajos por día (7/14/30/90 días), trabajos por herramienta, historial filtrable con detalle de cada trabajo, actividad reciente de auditoría (admin).

## Fase 4.1: Network Scanner
- `frontend/src/pages/NetworkPage.tsx`: estado real de Nmap (versión, privilegios), formulario (proyecto, objetivo con sugerencias del alcance, 4 perfiles, puertos, velocidad, máx. paquetes/s, -Pn), ejecución en vivo, resultados (resumen, topología lógica, hosts, puertos con filtros), comparación entre escaneos del mismo objetivo e historial.
- `components/Topology.tsx` (vista lógica radial), `lib/nmap.ts` (`diffScans`), tipos `NmapResult`.
- Perfiles que requieren privilegios se desactivan si Nmap no los tiene (con el comando `setcap` sugerido). El backend vuelve a validar todo.
- RustScan (`adapters/rustscan/adapter.py`): modo `-g` sin Nmap encadenado, `--addresses=` para que el objetivo nunca sea una opción, lote 50–1000 y timeout 300–5000 ms. Probado con RustScan 2.4.1 compilado desde el tag oficial (escaneo real contra 127.0.0.1 en la API y la UI).
- L0p4Map (`adapters/l0p4map/adapter.py`): CLI `scan -o json -f`. Su CLI exige root real; si NEXUS no corre como root aparece como «Requiere configuración» y se importa su JSON. **Siempre sondea la puerta de enlace por defecto** aunque no esté en el objetivo (comprobado en `core/scanner.py` y en una ejecución real): NEXUS exige que la puerta de enlace también esté autorizada (`ToolAdapter.implicit_targets`).
- `POST /api/jobs/import`: importa Nmap XML (defusedxml), L0p4Map JSON o RustScan `-g` a un proyecto; queda marcado como importado y auditado.

## Fase 4.2: IP Intelligence
- `backend/nexus/intel/ip.py`: clasificación local (pública/privada/…), DNS inverso y 7 fuentes: RDAP (rdap.org), IPinfo (token opcional), Shodan InternetDB, lista de salida de Tor, AbuseIPDB, VirusTotal y OTX (con clave).
- `api/intel_routes.py`: `POST /api/intel/ip`, `GET /api/intel/ip/history`, `GET /api/intel/ip/{ip}` (sólo caché), `GET /api/intel/sources`. Tabla `intel_cache` (migración `0003`): caché de 24 h por fuente; los errores no se cachean y un fallo al refrescar no borra el dato anterior.
- Estados honestos por fuente: con datos, sin datos, sin clave, no consultada (IP no pública: nunca sale del equipo) o error. Resumen con la fuente de cada dato y la fecha.
- Frontend `pages/IpPage.tsx` + `components/WorldMap.tsx` (mapa offline con world-atlas, ISC): ubicación aproximada con aviso, red y propietario, reputación, detalle por fuente e historial.
- **No verificado contra las APIs reales**: el entorno de desarrollo no tiene salida a esos dominios. Los parsers siguen el formato documentado y se prueban con un transporte simulado.

## Fase 4.3: OSINT
- Sherlock (`adapters/sherlock`): `--csv --folderoutput --print-all --timeout -- usuario` (flags comprobados en 0.16.2). Resultado: perfiles encontrados, recuento por estado y aviso de que un perfil no confirma identidad. Sin alcance (no contacta con un objetivo).
- theHarvester (`adapters/theharvester`): sólo fuentes públicas gratuitas (crt.sh, CertSpotter, HackerTarget, RapidDNS, OTX, urlscan) y `-f` JSON; nunca `-c`, `-t`, `--screenshot`, `-r`, `-s`. El parser acepta las claves antiguas y nuevas.
- Photon (`adapters/photon`): **acción activa con alcance obligatorio** (la URL debe estar autorizada en el proyecto). Sin `--dns`, `--wayback`, `--clone` ni `--keys`. Probado con un rastreo real de un sitio local a través de la API y la UI.
- SpiderFoot: servicio local en 127.0.0.1:5001 (iniciar, detener, abrir su interfaz, logs). Probado arrancándolo desde NEXUS (SpiderFoot 4.0.0). Sus dependencias fijadas (lxml<5) no compilan con Python 3.13+: el instalador admite `python_max` y usa python3.12/3.11 si existen (en Kali se instala con apt).
- OSINT Framework: su web estática `public/` se sirve sin modificar con `python -m http.server` en 127.0.0.1:4181 (origen propio). Probado.
- Recon-ng, Maltego y Amass: se detecta si están instalados y se explica cómo usarlos; su integración sigue **pendiente** (Recon-ng por scripts de recursos, Amass 4.x por su nuevo formato; Maltego no tiene API en la edición gratuita).
- Frontend `pages/OsintPage.tsx`: pestañas Usuario, Dominio y correos, Rastreo web y Herramientas; salida en vivo, resultado por herramienta con fuente y fecha, historial filtrable. La salida de los trabajos ya no muestra códigos de color ANSI.
- **Pendiente del módulo OSINT** (estaba en la descripción original): grafo de relaciones entre entidades e investigaciones guardadas por proyecto. Los metadatos de archivos se harán en File Forensics (4.8).
- No verificado aquí contra Internet: Sherlock y theHarvester (el entorno no tiene salida a esos sitios); sus parsers se prueban con la salida real documentada en su código.

## Fase 4.9: Utilities
- `frontend/src/lib/tools.ts` + `pages/UtilitiesPage.tsx`, **en el navegador** (no se envía nada): hashes MD5/SHA-1/SHA-256/SHA-512 de texto o fichero, Base64/Base64URL/hex/URL, calculadora de subredes IPv4 e IPv6 (BigInt), JWT (cabecera, carga, fechas y avisos; sin verificar firma), regex, generador de contraseñas con `crypto.getRandomValues` sin sesgo y estimación de entropía, timestamps (s/ms/µs/ns ↔ ISO y hora local) y analizador de URL (host real, parámetros, @, punycode, IP, redirecciones abiertas).
- **En el servidor** (`api/utils_routes.py`, rol analista, auditado): consulta DNS de un tipo concreto (PTR automático para IP), cabeceras HTTP con análisis de cabeceras de seguridad, cookies y software revelado (GET por salto, redirecciones seguidas a mano, máx. 5) y certificado TLS. Los destinos internos (localhost, privados…) sólo con un proyecto que los tenga autorizados; cada salto se comprueba.
- WHOIS: se usa RDAP desde DNS & Domains e IP Intelligence (enlazados), en vez de duplicarlo.
- Desaparece la página genérica «módulo en desarrollo»: todos los módulos del menú están implementados. Dependencia nueva: `spark-md5` (MIT/WTFPL), porque Web Crypto no ofrece MD5.

## Fase 4.8: File Forensics
- `backend/nexus/intel/forensics.py` + `api/forensics_routes.py`: subida de un fichero (máx. `NEXUS_FORENSICS_MAX_MB`, 200 por defecto) a `data/forensics/tmp` con nombre neutro, permisos 600 y sin bit de ejecución; **nunca se ejecuta ni se abre con su aplicación** y se borra al terminar. Sólo se guarda el resultado (tabla `forensic_analyses`, migración `0005`).
- Tipo real por firma (tabla propia) + libmagic (`file`), comparado con la extensión; MD5, SHA-1, SHA-256, entropía.
- Metadatos con ExifTool (proceso aparte, sin shell, 60 s y 1 GB como máximo; se ocultan los datos del fichero temporal).
- PE con `pefile` (arquitectura, secciones con entropía y permisos, importaciones, exportaciones, imphash, firma, overlay, empaquetadores) y ELF con `pyelftools` (bibliotecas, símbolos importados, PIE/NX/stripped).
- Indicadores: doble extensión, extensión que no cuadra, entropía alta, APIs sospechosas, secciones W+X, macros VBA y plantillas externas en Office, acciones automáticas y JavaScript en PDF, URL/IP/correos/claves de registro/rutas en las cadenas. Son pistas, no veredicto.
- Reputación del hash: botón que envía sólo el SHA-256 a Threat Intelligence (MalwareBazaar, ThreatFox, OTX, VirusTotal, MISP/OpenCTI). El fichero nunca sale del equipo.
- ExifTool pasa a «implementada» (modo library). Dependencias nuevas: `pefile` (MIT) y `pyelftools` (dominio público).
- Probado con ficheros reales: ELF del sistema, lanzador PE de pip (distlib), DOCM con macro, PDF con /OpenAction + /JS y PNG con metadatos leídos por ExifTool 12.76.
- Limitación conocida: algunas «IP» de las cadenas pueden ser números de versión (la UI lo advierte).

## Fase 4.7: Geo Intelligence
- God's Eye View (`adapters/gods_eye_view`): **implementado y probado de verdad**. Se instala como dice su README (git clone + `npm ci`) y se arranca con `npm run dev` en 127.0.0.1:4173 sin modificar nada. NEXUS comprueba la versión de Node que exige su package.json (`>=24.14.0 <25 || >=26 <27`): con Node antiguo el plan de instalación y el arranque se niegan explicando qué falta. Las claves de Ajustes AISStream y Cesium ion se le pasan como variables de entorno (nunca al log); el resto se configuran en su panel «POWER UP». Probado aquí con Node 24.24.0: NEXUS lo arrancó desde la UI y respondió (no admite iframe, se abre en ventana propia).
- Núcleo: `ServiceSpec.node_engines` y `ServiceSpec.secret_env`; `node_satisfies()` / `node_problem()` en `tools/service.py`.
- Mapa propio (`intel/geo.py`, `GET /api/intel/geo`): **no consulta nada nuevo**; usa lo guardado por IP Intelligence (IPinfo) y Threat Intelligence. Puntos coloreados por veredicto IOC, capa de países (IP investigadas o IOC con indicios), tablas por IP y por país, y lista de IOC de tipo IP sin geolocalizar con un botón para consultarlos en IPinfo. Aviso permanente de que la geolocalización IP es aproximada; fuente y fechas en el pie.
- Frontend `pages/GeoPage.tsx` y `WorldMap` con coropleta y tonos. Dependencia nueva: `i18n-iso-countries` (MIT) para nombres de país en español y códigos ISO numéricos.
- Captura `geo-mapa.png`: hecha con datos de prueba insertados en la caché (el entorno de desarrollo no llega a ipinfo.io); el test `test_geo.py` usa respuestas simuladas.
- **Pendiente**: hosts de los escaneos de red en el mapa (sólo tendría sentido para IP públicas ya consultadas).

## Fase 4.6: Web Security
- Nuclei (`adapters/nuclei`): perfiles configuración/exposición, tecnologías, CVE y «todas las no intrusivas». **Siempre** excluye las etiquetas dos, intrusive, fuzz, brute-force y default-login, los tipos code, headless, javascript y file, y desactiva interactsh (`-ni`). Acción para actualizar plantillas. Probado con Nuclei v3.11.1 (escaneo real por la API y la UI). Sin límite de memoria virtual: el runtime de Go aborta con él (comprobado).
- Nikto (`adapters/nikto`): perfil seguro (`-Tuning 123be`) o completo sin DoS ni subida de ficheros (`x60`); sin evasión ni mutaciones; `-ask no -nointeractive -nocheck`. Acepta el JSON de Nikto 2.5 y 2.6. Probado con Nikto 2.6.1.
- OWASP ZAP (`adapters/zap` + `tools/zap_runner.py`): el daemon local (127.0.0.1:8090, clave en data/zap.key) se maneja por su API desde un trabajo. Spider + pasivo por defecto; el escaneo activo exige confirmación expresa y se niega contra objetivos marcados como producción. **No probado contra un ZAP real** (el entorno no permite descargarlo); el cliente se prueba con un servidor ZAP simulado.
- Shannon (`adapters/shannon`): se ejecuta sin modificar (`npx @keygraph/shannon@latest start -u -r -c -w -o -f`). Modo análisis con `exploit: "false"` por defecto; modo con explotación con doble confirmación (casilla + escribir «EXPLOTAR host»). Nunca contra producción. Al cancelar, `shannon stop <workspace> --yes`. Comprueba Node, Docker y la configuración del proveedor de IA (`npx @keygraph/shannon setup`). **No probado de extremo a extremo** (sin Docker ni clave de IA en el entorno).
- Núcleo: `ToolAdapter.authorize()` (comprobación extra tras el Scope Guard), `cleanup_command()` (tras cancelar o agotar el tiempo) y `ActionSpec.memory_limit`.
- Frontend `pages/WebSecPage.tsx`: pestañas Nuclei, Nikto, ZAP (con control del servicio) y Shannon (requisitos, formulario con confirmaciones), resultados por gravedad, alertas de ZAP agrupadas, informe de Shannon e historial.

## Fase 4.5: Threat Intelligence
- `backend/nexus/intel/threat.py`: búsqueda de indicadores (IP, dominio, URL, MD5/SHA-1/SHA-256) con detección automática del tipo. Fuentes: abuse.ch ThreatFox, URLhaus y MalwareBazaar (Auth-Key gratuita), AlienVault OTX, VirusTotal, AbuseIPDB, y **MISP y OpenCTI propios** (URL + clave en Settings; opción de no verificar TLS para certificados autofirmados).
- Mismas reglas que IP Intelligence: caché de 24 h en `intel_cache` (kind=`ioc`), errores no cacheados, estado honesto por fuente. Las IP privadas y los dominios internos sólo se consultan en MISP/OpenCTI.
- Resumen prudente: malicioso / con indicios / sin indicios / sin respuesta, con señales por fuente, familias de malware, etiquetas y técnicas ATT&CK (de OTX y de las galaxias de MISP).
- `backend/nexus/intel/attack.py`: **MITRE ATT&CK Enterprise local**. El administrador ve qué se descarga (bundle STIX oficial ≈55 MB, origen, destino y licencia) y lo confirma; se genera un índice de tácticas, técnicas, grupos, software y mitigaciones. Probado con la descarga real (ATT&CK v20.1: 15 tácticas, 706 técnicas, 178 grupos).
- Endpoints: `POST /api/intel/threat`, `GET /api/intel/threat/{sources,history,lookup}`, `GET|POST /api/intel/attack…` (ver docs/API.md). Settings admite proveedores con URL (migración `0004`: la pista guarda la URL de la instancia).
- Frontend `pages/ThreatPage.tsx`: pestaña IOC (veredicto, señales, contexto, detalle por fuente, gráficos de tus consultas, historial) y pestaña ATT&CK (matriz filtrable, ficha de técnica con grupos, software y mitigaciones, grupos, resaltado de las técnicas del último indicador).
- CTI 360 sigue «No disponible» (paquete dañado, Fase 1 anexo A); la página lo indica.
- **Pendiente**: repositorio local de IOC propio (importar/etiquetar listas) y un mapa de amenazas. No verificado contra las APIs reales (sin salida en el entorno de desarrollo); MISP y OpenCTI tampoco, por no tener instancia.

## Fase 4.4: DNS & Domains
- `backend/nexus/intel/domain.py`: DNS con dnspython (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, `_dmarc`, DNSKEY), análisis de SPF, DMARC y CAA, RDAP de dominio (rdap.org), crt.sh y certificado TLS (handshake real; si no es de confianza, se muestra igualmente con el motivo).
- Endpoints `POST /api/intel/domain`, `GET /api/intel/domain/history`, `GET /api/intel/domain/{d}` sobre `intel_cache` (kind=domain). Los dominios internos (.local, .lan…) no se envían a RDAP ni a crt.sh.
- Adaptador Subfinder (`-oJ`, pasivo, sin alcance); probado con Subfinder v2.17.0 compilado desde el código oficial (en el sandbox no devuelve resultados por falta de red).
- Frontend `pages/DnsPage.tsx`: registro, TLS, seguridad del correo, tabla de registros, subdominios (crt.sh + Subfinder), detalle por fuente e historial. Las IP resueltas enlazan con IP Intelligence.
- Dependencia nueva: `dnspython`.

## Pruebas
- Backend: `cd backend && .venv/bin/python -m pytest` → **119 pruebas** (Utilities: cabeceras HTTP contra un servidor local real con redirección, TLS local y alcance para destinos internos, File Forensics con ELF, PE, DOCM, PDF y PNG reales, límites de tamaño y roles, Geo: capa propia desde la caché, comprobación de versión de Node y paso de claves a God's Eye View, Web Security con escaneos reales de Nikto y Nuclei, cliente de ZAP y controles de Shannon, Threat Intelligence con transporte simulado y ATT&CK con el bundle real, OSINT: Sherlock/theHarvester/Photon con un rastreo real de Photon y el alcance obligatorio, DNS/TLS real con certificado autofirmado, Subfinder, IP Intelligence con transporte simulado, RustScan/L0p4Map/importación y alcance de la puerta de enlace, instalador y servicios, actividad del dashboard, Scope Guard, seguridad, parser Nmap con XML reales, registro de herramientas, API: setup, CSRF, bloqueo, roles, alcance, cifrado de claves y **un escaneo Nmap real contra 127.0.0.1** y **una instalación/desinstalación real de Photon** —requiere red; `NEXUS_TEST_NO_NET=1` la omite).
- Frontend: `cd frontend && npm test` (14 pruebas: utilidades —Base64, subredes, JWT, contraseñas, URL, timestamps—, navegación, insignias, DataTable, gráficos, plan de instalación, comparación de escaneos, limpieza de ANSI) y `npx tsc -b`.
- Instalador probado en Ubuntu 24.04 (contenedor de desarrollo) con `-y`.
- No probado todavía: `docker compose build` (el entorno de desarrollo no tenía demonio Docker), Kali real.

## Siguiente paso (Fase 4: integraciones)
1. Revisión de la Fase 4 por el usuario y pruebas en Kali (ZAP, Shannon, God's Eye View con Node 24, APIs CTI reales).
2. OSINT pendiente: grafo de relaciones, investigaciones guardadas, Recon-ng y Amass.
3. Threat Intelligence pendiente: repositorio propio de IOC y mapa de amenazas.
4. Web Security: probar ZAP y Shannon en Kali con sus requisitos reales.

## Problemas conocidos
- CTI 360 publicado con 17 ficheros dañados (ver Fase 1, anexo A): marcado como «No disponible».
- L0p4Map CLI no funciona en Windows (no afecta a Linux).
- God's Eye View no admite iframe: se abre en ventana propia. Necesita Node 24.14+/26.x, más nuevo que el de los repositorios de Kali/Debian.
- Instalaciones desde releases de GitHub (`go-release`) aún no automatizadas: en Debian/Ubuntu el plan indica el paso manual.
- `docker compose build` y una instalación en Kali real siguen sin probarse en el entorno de desarrollo.
