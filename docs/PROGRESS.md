# NEXUS — Documento de progreso

Última actualización: 14-12-2026 · Rama de trabajo: `fase-3-interfaz`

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
- **Fase 3 — Interfaz principal:** ✅ completada en `fase-3-interfaz` (ver abajo).
- **Fase 4 — Integraciones:** ⏳ Nmap integrado en backend (sin UI). Resto pendiente.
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

## Pruebas
- Backend: `cd backend && .venv/bin/python -m pytest` → **66 pruebas** (instalador y servicios, actividad del dashboard, Scope Guard, seguridad, parser Nmap con XML reales, registro de herramientas, API: setup, CSRF, bloqueo, roles, alcance, cifrado de claves y **un escaneo Nmap real contra 127.0.0.1** y **una instalación/desinstalación real de Photon** —requiere red; `NEXUS_TEST_NO_NET=1` la omite).
- Frontend: `cd frontend && npm test` (6 pruebas: navegación, insignias, DataTable, gráficos, plan de instalación) y `npx tsc -b`.
- Instalador probado en Ubuntu 24.04 (contenedor de desarrollo) con `-y`.
- No probado todavía: `docker compose build` (el entorno de desarrollo no tenía demonio Docker), Kali real.

## Siguiente paso (Fase 4: integraciones)
1. Network Scanner: formulario con los perfiles de Nmap, selección de proyecto/objetivo, resultados en tabla y mapa de red; L0p4Map y RustScan.
2. OSINT: theHarvester, Sherlock, Photon, SpiderFoot (servicio), Recon-ng, Amass y Subfinder con parsers reales.
3. IP Intelligence y Threat Intelligence con los proveedores configurados (fuente y fecha visibles; geolocalización aproximada).
4. Web Security: ZAP (API local), Nikto, Nuclei con plantillas no intrusivas por defecto; Shannon según su documentación.
5. Geo (God's Eye View), DNS, File Forensics (ExifTool, hashes), Utilities.

## Problemas conocidos
- CTI 360 publicado con 17 ficheros dañados (ver Fase 1, anexo A): marcado como «No disponible».
- L0p4Map CLI no funciona en Windows (no afecta a Linux).
- God's Eye View no admite iframe: se abrirá en ventana propia.
- Instalaciones desde releases de GitHub (`go-release`) aún no automatizadas: en Debian/Ubuntu el plan indica el paso manual.
- `docker compose build` y una instalación en Kali real siguen sin probarse en el entorno de desarrollo.
