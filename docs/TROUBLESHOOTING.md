# Resolución de problemas

**La web muestra sólo la API / 404 en `/`.** Falta compilar la interfaz: `cd frontend && npm ci && npm run build`.

**`RuntimeError: NEXUS_HOST=… no es loopback`.** Has configurado otra IP. Para exponer en la LAN define
`NEXUS_ALLOW_LAN=true` y pon HTTPS delante (no recomendado sin necesidad).

**Nmap aparece como disponible pero «Servicios, versiones y SO» se rechaza por privilegios.** Aplica
`sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(command -v nmap))` y pulsa «Volver a comprobar» en el Tool Manager.
Sin privilegios, NEXUS usa connect scan (`-sT`) y no ofrece detección de SO.

**«Objetivo no autorizado».** Añade el objetivo (o la red que lo contiene) al proyecto en Reports → Objetivos autorizados.

**«Rango demasiado grande».** Por defecto: redes privadas hasta /16, públicas hasta /24. Divide el rango o ajusta
`NEXUS_MAX_PRIVATE_PREFIX_V4` / `NEXUS_MAX_PUBLIC_PREFIX_V4` en `.env`.

**Docker: «el demonio no está en marcha» o «sin permiso».** `sudo systemctl start docker` y añade tu usuario al grupo:
`sudo usermod -aG docker $USER` (cierra sesión y vuelve a entrar). Sólo es necesario para ZAP, Shannon y servicios opcionales.

**Cuenta bloqueada.** Espera 15 minutos o restablece la contraseña: `backend/.venv/bin/nexus reset-password <usuario>`.

**He perdido `data/master.key`.** Las claves API guardadas ya no se pueden descifrar: vuelve a introducirlas en Settings.

**Un trabajo aparece como «Interrumpido».** El backend se reinició mientras se ejecutaba. Vuelve a lanzarlo.

**Logs.** `data/logs/nexus.log` (aplicación) y `data/jobs/<id>/output.log` (salida de cada herramienta).
