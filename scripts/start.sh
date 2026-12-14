#!/usr/bin/env bash
# Arranca NEXUS (API + interfaz compilada) en 127.0.0.1:8700.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ -x backend/.venv/bin/nexus ]] || { echo "Ejecuta antes scripts/install-linux.sh" >&2; exit 1; }
[[ -f frontend/dist/index.html ]] || echo "[!] frontend/dist no existe: sólo estará disponible la API (/api/docs)." >&2
exec backend/.venv/bin/nexus serve "$@"
