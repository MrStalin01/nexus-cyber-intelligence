"""OSINT Framework: web estática (sólo enlaces a recursos). Se sirve sin modificar desde tools/osint-framework/src/public
con `python -m http.server` en 127.0.0.1:4181. Se usa un puerto propio (otro origen) para que su JavaScript no comparta
origen ni cookies con NEXUS."""

from nexus.tools.service import ServiceAdapter


class Adapter(ServiceAdapter):
    marker = "public/index.html"
