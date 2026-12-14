# Seguridad de NEXUS

## Modelo de amenaza
NEXUS se ejecuta en el equipo del analista y controla herramientas capaces de generar tráfico ofensivo. Los riesgos
principales son: que alguien no autorizado use la plataforma, que se ejecuten comandos arbitrarios, que se escaneen
objetivos sin permiso y que se filtren claves de proveedores.

## Controles implementados (Fase 2)
- **Exposición:** bind a `127.0.0.1`; cualquier otra dirección exige `NEXUS_ALLOW_LAN=true`.
- **Autenticación:** Argon2id (t=3, m=64 MiB, p=2), política de contraseñas (≥12, 3 clases, sin el usuario),
  sesiones aleatorias de 256 bits guardadas sólo como hash SHA-256, caducidad 12 h, bloqueo de cuenta y límite por IP.
- **CSRF:** cookie `SameSite=Strict` + token de doble envío obligatorio en métodos no seguros.
- **WebSockets:** requieren sesión y comprueban `Origin` (Cross-Site WebSocket Hijacking).
- **Roles:** viewer / analyst / admin, comprobados en cada endpoint.
- **Ejecución de procesos:** sólo acciones declaradas por los adaptadores; parámetros validados con Pydantic
  (`extra="forbid"`); argv sin shell; `--` antes del objetivo; ejecutable resuelto por el backend; grupo de procesos
  propio; `RLIMIT_AS` y sin core dumps; tiempo máximo; tamaño máximo de salida; entorno sin variables `NEXUS_*`.
- **Scope Guard:** acciones activas sólo contra objetivos autorizados del proyecto, con declaración de autorización y
  límites de tamaño de rango; marca de producción para bloquear pruebas de explotación (Shannon, Fase 4).
- **Secretos:** claves API cifradas con Fernet; clave maestra en `data/master.key` (0600) o `NEXUS_MASTER_KEY`.
- **Auditoría:** login, cambios de alcance, trabajos (con el comando exacto), claves, configuración; incluye las
  denegaciones. Los campos sensibles se enmascaran.
- **Cabeceras:** CSP estricta, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` en la API.
- **XML:** la salida de Nmap se parsea con `defusedxml` (sin entidades externas).

## Privilegios de red
NEXUS no necesita ejecutarse como root. Para SYN scan, ARP y detección de SO se recomienda dar capacidades sólo al
binario de nmap: `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(command -v nmap))`. Esto permite a
cualquier usuario local usar nmap con esas capacidades; valora si es aceptable en tu equipo.

## Pendiente
HTTPS integrado para modo LAN, rotación de la clave maestra, 2FA local, exportación firmada de la auditoría.
