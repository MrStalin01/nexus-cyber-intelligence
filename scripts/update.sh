#!/usr/bin/env bash
# Actualiza NEXUS: muestra los cambios pendientes, pide confirmación, actualiza código,
# dependencias, frontend y base de datos. Las herramientas externas se actualizan desde el Tool Manager.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
git fetch --quiet origin
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
PENDING="$(git log --oneline "HEAD..origin/$BRANCH" || true)"
if [[ -z "$PENDING" ]]; then echo "NEXUS ya está actualizado ($BRANCH)."; exit 0; fi
echo "Cambios disponibles en origin/$BRANCH:"; echo "$PENDING"
read -r -p "¿Actualizar ahora? [s/N] " ans
[[ "$ans" =~ ^[sSyY]$ ]] || exit 0
cp -a data/nexus.db "data/nexus.db.bak-$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
git pull --ff-only origin "$BRANCH"
backend/.venv/bin/pip install -q -e backend
if command -v node >/dev/null; then (cd frontend && npm ci --no-audit --no-fund && npm run build); fi
backend/.venv/bin/nexus migrate
echo "Actualizado. Reinicia NEXUS para aplicar los cambios."
