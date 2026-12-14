# Herramientas: instalación gestionada y servicios

NEXUS detecta cada herramienta en este orden: ruta personalizada (Tool Manager → detalle) → `tools/<id>/bin/<exe>`
(instalada por NEXUS) → `PATH` del sistema. Si no la encuentra, aparece como **No instalada**. Nada se simula.

## Instalar, actualizar y desinstalar desde la interfaz

1. Tool Manager → selecciona la herramienta → **Instalar / Actualizar / Desinstalar** (sólo administradores).
2. NEXUS muestra el **plan exacto**: cada comando (argv completo), su directorio y los pasos internos.
3. Nada se ejecuta hasta pulsar **Confirmar y ejecutar**. El plan lleva una huella (`plan_id`): si cambia algo entre la
   vista previa y la confirmación (otra versión, otra ruta), el trabajo se rechaza y hay que revisar el plan de nuevo.
4. La instalación corre como un trabajo más: log en vivo, cancelable, auditada (`tools.manage`).

Sólo se puede desinstalar lo que instaló NEXUS (tabla `managed_installs`). Lo instalado a mano o por el sistema no se toca.

### Métodos

| Método | Qué hace | Dónde |
|---|---|---|
| `apt` | `sudo -n nexus-pkg-helper install <paquetes>` | sistema |
| `venv-git` | `git clone --depth 1` + venv propio + `pip install` + lanzador | `tools/<id>/` |
| `venv-pip` | venv propio + `pip install <paquete>` + lanzador | `tools/<id>/` |
| `git` | `git clone --depth 1` (herramientas de datos, p. ej. OSINT Framework) | `tools/<id>/src` |
| `npm-git` | `git clone` + `npm ci` | `tools/<id>/src` |
| `docker` | `docker pull` / `docker rmi` | Docker |
| `go-release`, `manual` | no automatizados: el plan explica qué hacer | — |

Cada herramienta Python tiene **su propio entorno virtual**: no se mezclan dependencias. Si el manifiesto indica `python_max` (p. ej. SpiderFoot: `3.12`), el venv se crea con el python3.X más reciente que no lo supere; si no hay ninguno, el plan lo explica en vez de fallar a medias.

### Tabla por herramienta (Kali · Debian/Ubuntu)

| Herramienta | Kali | Debian / Ubuntu | Servicio |
|---|---|---|---|
| Nmap | apt `nmap` | apt `nmap` | |
| L0p4Map | venv-git | venv-git | |
| RustScan | apt `rustscan` | manual (release de GitHub) | |
| Amass | apt `amass` | manual (release de GitHub) | |
| Subfinder | apt `subfinder` | manual (release de GitHub) | |
| Nuclei | apt `nuclei` | manual (release de GitHub) | |
| theHarvester | apt `theharvester` | venv-git | |
| Sherlock | apt `sherlock` | venv-pip `sherlock-project` | |
| Recon-ng | apt `recon-ng` | venv-git | |
| SpiderFoot | apt `spiderfoot` | venv-git (Python ≤ 3.12) | sí (127.0.0.1:5001) |
| Photon | venv-git | venv-git | |
| OSINT Framework | git | git | sí (127.0.0.1:4181, servidor HTTP de Python) |
| Maltego | apt `maltego` | manual (descarga oficial) | |
| OWASP ZAP | apt `zaproxy` | manual | sí (127.0.0.1:8090, clave API local) |
| Nikto | apt `nikto` | apt `nikto` | |
| ExifTool | apt `libimage-exiftool-perl` | apt | |
| God's Eye View | npm-git | npm-git | sí (127.0.0.1:4173, ventana propia) |
| Shannon | manual (requiere Docker + Node/npx, según su documentación) | manual | |
| CTI 360 | no disponible (publicación dañada, ver Fase 1) | — | |

## Helper de paquetes (apt sin ejecutar NEXUS como root)

NEXUS nunca se ejecuta como root. Para que pueda instalar paquetes apt desde la interfaz hay que instalar, una vez,
un helper con lista blanca:

```bash
./scripts/setup-pkg-helper.sh
```

El script muestra lo que va a hacer y pide confirmación. Instala:

- `/usr/local/lib/nexus/nexus-pkg-helper` (root, 0755): sólo acepta `check|install|upgrade|remove`, máximo 20
  paquetes, nombres validados con expresión regular y **presentes en la lista blanca**.
- `/etc/nexus/pkg-allowlist` (root, 0644): generada con `nexus pkg-allowlist` a partir de los manifiestos
  (sólo los paquetes que declaran las herramientas de NEXUS).
- `/etc/sudoers.d/nexus-pkg-helper`: `NOPASSWD` **sólo** para ese helper y para tu usuario; validado con `visudo -c`.

Sin el helper, los planes apt aparecen como «no compatible» y muestran el comando manual (`sudo apt install …`).
Para retirarlo: `sudo rm /etc/sudoers.d/nexus-pkg-helper /usr/local/lib/nexus/nexus-pkg-helper /etc/nexus/pkg-allowlist`.

## Servicios (SpiderFoot, ZAP, God's Eye View)

En el detalle de la herramienta: **Iniciar / Detener / Abrir / Logs** (rol analista o superior, auditado).

- Siempre escuchan en `127.0.0.1`.
- Se lanzan sin shell, en su propio grupo de procesos; al detener NEXUS se detienen todos.
- Log en `data/services/<id>.log` (la clave de ZAP aparece enmascarada).
- ZAP usa una clave API aleatoria guardada en `data/zap.key` (permisos 600).
- God's Eye View envía `X-Frame-Options: DENY`, así que se abre en una ventana aparte, no embebido. Exige Node 24.14+ o 26.x (NEXUS lo comprueba antes de instalar y de arrancar; en Kali instala Node desde nodejs.org o nvm). Las claves de AISStream y Cesium ion guardadas en Ajustes se le pasan como variables de entorno; las demás se ponen en su panel «POWER UP».
