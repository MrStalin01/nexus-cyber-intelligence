# API de NEXUS

Base: `http://127.0.0.1:8700`. Referencia interactiva (OpenAPI): `/api/docs`.

Autenticación por cookie de sesión `nexus_session` (HttpOnly). Toda petición que modifica datos (POST, PUT, PATCH,
DELETE) debe enviar la cabecera `X-CSRF-Token` con el valor de la cookie `nexus_csrf`.

Roles: `viewer` (consulta), `analyst` (ejecuta análisis y gestiona proyectos), `admin` (usuarios, claves, rutas de herramientas, auditoría).

## Sistema
| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/health` | público | Estado y versión |
| GET | `/api/system/status` | viewer | Plataforma, CPU/memoria/disco, herramientas por estado, Docker, trabajos recientes, denegaciones 7 días |
| GET | `/api/system/activity?days=14` | viewer | Trabajos por día y estado, por herramienta; últimos eventos de auditoría (sólo admin) |
| GET | `/api/system/logs` | admin | Últimos 100 kB de `data/logs/nexus.log` |
| GET | `/api/audit?limit=&offset=&action=&outcome=` | admin | Registro de auditoría |

## Autenticación y usuarios
| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/auth/status` | público | `setup_required`, `authenticated`, `user`, `csrf_token` |
| POST | `/api/auth/setup` | público (una vez) | Crea el primer administrador `{username, password}` |
| POST | `/api/auth/login` | público | `{username, password}`. 10 intentos/min por IP; bloqueo de cuenta tras 5 fallos (15 min) |
| POST | `/api/auth/logout` | viewer | Cierra la sesión |
| POST | `/api/auth/password` | viewer | `{current_password, new_password}`; cierra el resto de sesiones |
| GET/POST | `/api/users` | admin | Lista / crea usuarios `{username, password, role}` |

## Herramientas
| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/tools` | viewer | Manifiesto + estado real (instalada, ruta, versión, privilegios) + acciones + plan de instalación |
| GET | `/api/tools/{id}` | viewer | Igual para una herramienta |
| PUT | `/api/tools/{id}/config` | admin | `{custom_path, enabled}`. La ruta debe ser absoluta, ejecutable y llamarse como el ejecutable declarado |
| GET | `/api/tools/{id}/plan?op=install\|update\|uninstall` | admin | Plan exacto (pasos, argv, cwd) y `plan_id` |
| POST | `/api/tools/{id}/manage` | admin | `{op, plan_id, confirm: true}` → crea un trabajo de instalación. 409 si el plan cambió u otra operación está en curso |
| POST | `/api/tools/{id}/service/start\|stop` | analyst | Inicia/detiene el servicio local (127.0.0.1) |
| GET | `/api/tools/{id}/service/logs` | analyst | Últimos 100 kB del log del servicio |

## Proyectos y alcance
| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET/POST | `/api/projects` | viewer / analyst | Lista / crea `{name, description}` |
| GET/PATCH/DELETE | `/api/projects/{id}` | viewer / analyst / admin | Consulta, edita, borra |
| POST | `/api/projects/{id}/targets` | analyst | Autoriza objetivo `{value, attestation, include_subdomains, is_production}` |
| DELETE | `/api/projects/{id}/targets/{tid}` | analyst | Retira objetivo |

Objetivos válidos: IP, CIDR (privado ≤ /16, público ≤ /24, IPv6 ≤ /112), dominio, URL http(s). Se rechazan rangos con
guiones, comodines, listas, espacios y metacaracteres.

## Trabajos
| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| POST | `/api/jobs` | analyst | `{tool_id, action_id, params, project_id}`. Comprueba disponibilidad, parámetros, alcance y privilegios. OSINT: `sherlock/username {username, timeout}`, `theharvester/passive {domain, sources, limit}` (sin proyecto), `photon/crawl {url, level, threads, delay, timeout}` (proyecto y alcance obligatorios). Web: `nuclei/scan {url, profile, severity, rate_limit}`, `nuclei/update_templates`, `nikto/scan {url, profile, maxtime_min, pause_s}`, `zap/spider` y `zap/active {url, max_minutes, max_depth, confirm_active}` (ZAP en marcha), `shannon/analysis` y `shannon/exploit {url, repo, description, confirm_authorization, confirm_text}` |
| POST | `/api/jobs/import` | analyst | `{tool_id: nmap\|l0p4map\|rustscan, project_id, filename, content}`: importa la salida de una ejecución externa (sin tráfico) |
| GET | `/api/jobs?status=&tool_id=&project_id=` | viewer | Historial |
| GET | `/api/jobs/{id}` | viewer | Detalle con `command` exacto, `result` y `error` |
| GET | `/api/jobs/{id}/log` | viewer | Salida de la herramienta |
| POST | `/api/jobs/{id}/cancel` | analyst | Cancela (SIGTERM al grupo de procesos, SIGKILL a los 5 s) |
| WS | `/api/ws/jobs` | viewer | Cambios de estado y progreso de todos los trabajos |
| WS | `/api/ws/jobs/{id}` | viewer | Líneas de salida y progreso de un trabajo |

Ejemplo (Nmap, servicios y versiones):
```json
POST /api/jobs
{"tool_id": "nmap", "action_id": "services", "project_id": 1,
 "params": {"target": "192.168.1.0/24", "ports": "top1000", "timing": 3, "max_rate": 300}}
```

## Claves de proveedores
| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/settings/providers` | viewer | Catálogo con estado (nunca devuelve la clave, sólo los 4 últimos caracteres) |
| PUT | `/api/settings/providers/{id}` | admin | `{api_key, test=true}` (MISP/OpenCTI: además `url` y `verify_tls`); cifra, guarda y prueba |
| POST | `/api/settings/providers/{id}/test` | analyst | Repite la prueba real |
| DELETE | `/api/settings/providers/{id}` | admin | Elimina la clave |


## IP Intelligence

| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| POST | `/api/intel/ip` | analyst | `{ip, refresh?, sources?}`. Clasificación, DNS inverso y fuentes (caché 24 h). IP no pública: no se consulta fuera |
| GET | `/api/intel/ip/history` | viewer | IP consultadas, con país, organización y puntuación de abuso si existen |
| GET | `/api/intel/ip/{ip}` | viewer | Sólo datos guardados (no consulta fuentes) |
| GET | `/api/intel/sources` | viewer | Fuentes y si tienen clave configurada |
| POST | `/api/intel/domain` | analyst | `{domain, refresh?, sources?}`: DNS, RDAP, crt.sh, TLS (caché 24 h) |
| GET | `/api/intel/domain/history` | viewer | Dominios consultados |
| GET | `/api/intel/domain/{domain}` | viewer | Sólo datos guardados |
| POST | `/api/intel/threat` | analyst | `{indicator, refresh?, sources?}`: IP, dominio, URL o hash en ThreatFox, URLhaus, MalwareBazaar, OTX, VirusTotal, AbuseIPDB, MISP, OpenCTI (caché 24 h) |
| GET | `/api/intel/threat/sources` | viewer | Fuentes CTI, tipos admitidos y si tienen clave |
| GET | `/api/intel/threat/history` | viewer | Indicadores consultados con su resultado |
| GET | `/api/intel/threat/lookup?indicator=` | viewer | Sólo datos guardados |
| GET | `/api/intel/attack` | viewer | Estado del dataset ATT&CK (versión, fecha, origen, licencia) |
| POST | `/api/intel/attack/download` | admin | Sin `confirm`: devuelve el plan. Con `{confirm: true}`: descarga el bundle oficial y genera el índice |
| GET | `/api/intel/attack/matrix` | viewer | Tácticas con sus técnicas |
| GET | `/api/intel/attack/techniques?q=&tactic=` · `/techniques/{id}` | viewer | Búsqueda y ficha de técnica (grupos, software, mitigaciones) |
| GET | `/api/intel/attack/groups?q=` · `/groups/{id}` | viewer | Grupos y sus técnicas |
| POST | `/api/forensics/analyze` | analyst | multipart `file`: análisis estático (el fichero se borra al terminar; máx. `NEXUS_FORENSICS_MAX_MB`) |
| GET | `/api/forensics?sha256=` · `/api/forensics/{id}` | viewer | Historial de análisis y detalle |
| DELETE | `/api/forensics/{id}` | analyst | Borra un análisis (auditado) |
| POST | `/api/utils/http` | analyst | `{url, project_id?}`: cabeceras y análisis de seguridad; destinos internos sólo con proyecto que los autorice |
| POST | `/api/utils/tls` | analyst | `{host, port?, project_id?}`: certificado TLS |
| POST | `/api/utils/dns` | analyst | `{name, rtype}`: una consulta DNS (PTR automático para IP) |
| GET | `/api/intel/geo` | viewer | Capa geográfica con lo ya guardado: IP con coordenadas de IPinfo, veredicto IOC, recuento por país, IOC IP sin geolocalizar, fuente y fechas. No consulta nada |
