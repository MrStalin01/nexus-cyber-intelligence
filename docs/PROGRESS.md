# NEXUS — Documento de progreso

Última actualización: 14-12-2026

## Estado actual
- **Fase 1 (investigación y arquitectura): análisis completado, propuesta presentada, pendiente de aprobación.** Ver `FASE1_ARQUITECTURA.md`.
- Fases 2–6: no iniciadas. No existe código de la plataforma todavía.

## Decisiones pendientes del usuario
1. Repositorio de destino (propuesto: nuevo repo privado `MrStalin01/nexus-cyber-intelligence`).
2. Visto bueno a la arquitectura (FastAPI + React/Vite, cola propia, adaptadores YAML+Python, Scope Guard).
3. CTI 360: reparar los 17 ficheros dañados con un parche aislado (propuesto) o esperar al archivo original íntegro.

## Hechos verificados (para retomar en otra sesión)
- Repos revisados en estos commits: L0p4Map `main` 27-07-2026; Shannon `main` 02-12-2026; God's Eye View `main` 14-12-2026 (merge PR #2397); CTI 360 commit `d4d8784` (11-12-2026).
- CTI 360: `CTI360-GitHub.rar` con 17 ficheros truncados; `pytest` falla con ImportError `CorrelationService`.
- L0p4Map CLI: `os.getuid()` → no funciona en Windows.
- God's Eye View: `X-Frame-Options: DENY` → no se puede embeber en iframe; Node 24.14+/26.
- Shannon: Windows solo vía WSL2; modo solo análisis con `exploit: "false"`; `status --json`, `scans --json`.

## Próximo paso
Fase 2: esqueleto backend (FastAPI, DB, auth, logs, cola, registro de adaptadores), frontend (Vite+React+Tailwind, layout SOC, login), Docker Compose y scripts base.
