# NEXUS — Documento de progreso

Última actualización: 14-12-2026 · Rama de trabajo: `fase-2-infraestructura`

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
- **Fase 2 — Infraestructura:** ✅ completada (ver abajo).
- **Fase 3 — Interfaz principal:** ⏳ parcialmente adelantada (layout, Dashboard básico, Tool Manager, Settings). Pendiente: gráficos, panel de actividad, instalación gestionada desde la UI, logs de servicios.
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

## Pruebas
- Backend: `cd backend && .venv/bin/python -m pytest` → **54 pruebas** (Scope Guard, seguridad, parser Nmap con XML reales, registro de herramientas, API: setup, CSRF, bloqueo, roles, alcance, cifrado de claves y **un escaneo Nmap real contra 127.0.0.1**).
- Frontend: `cd frontend && npm test` (2 pruebas) y `npx tsc -b`.
- Instalador probado en Ubuntu 24.04 (contenedor de desarrollo) con `-y`.
- No probado todavía: `docker compose build` (el entorno de desarrollo no tenía demonio Docker), Kali real.

## Siguiente paso (Fase 3)
1. Dashboard con gráficos (ECharts): actividad por día, trabajos por herramienta, alertas.
2. Instalación/actualización/desinstalación gestionada desde el Tool Manager con plan + confirmación (apt vía `pkexec`/sudo, releases Go verificadas por checksum, venvs por herramienta).
3. Inicio/parada y logs de servicios (ZAP, SpiderFoot, God's Eye View) y perfiles de Docker Compose.
4. Componentes reutilizables: tabla con filtros, visor de trabajo con progreso en vivo por WebSocket.

## Problemas conocidos
- CTI 360 publicado con 17 ficheros dañados (ver Fase 1, anexo A): marcado como «No disponible».
- L0p4Map CLI no funciona en Windows (no afecta a Linux).
- God's Eye View no admite iframe: se abrirá en ventana propia.
