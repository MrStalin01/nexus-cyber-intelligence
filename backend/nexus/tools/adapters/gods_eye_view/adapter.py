"""God's Eye View: se ejecuta tal cual lo publica su autor (`npm ci` + `npm run dev`), ligado a 127.0.0.1:4173.
NEXUS no lo modifica ni lo embebe (envía X-Frame-Options: DENY): lo instala, comprueba la versión de Node que exige su
package.json, lo arranca/detiene y le pasa como variables de entorno las claves que el usuario haya guardado en Ajustes."""

from nexus.tools.service import ServiceAdapter


class Adapter(ServiceAdapter):
    marker = "package.json"
