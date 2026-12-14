#!/usr/bin/env bash
# Instalador de NEXUS Cyber Intelligence para Kali Linux, Debian y Ubuntu.
# - Muestra lo que va a instalar y pide confirmación antes de cada paso con privilegios.
# - Crea un entorno virtual propio para el backend (no toca el Python del sistema).
# - Compila el frontend con Node >= 20.19 (o dentro de un contenedor node:22 si Docker está disponible).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/backend/.venv"
ASSUME_YES=false
[[ "${1:-}" == "-y" || "${1:-}" == "--yes" ]] && ASSUME_YES=true

c_info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
c_warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
c_err()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; }
confirm() {
  $ASSUME_YES && return 0
  read -r -p "$1 [s/N] " ans
  [[ "$ans" =~ ^[sSyY]$ ]]
}
SUDO=""
if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null || { c_err "Se necesita sudo para instalar paquetes del sistema."; exit 1; }
  SUDO="sudo"
fi

# --- 1. Sistema --------------------------------------------------------------
. /etc/os-release
c_info "Sistema detectado: ${PRETTY_NAME:-desconocido}"
case "${ID:-}" in
  kali|debian|ubuntu|parrot|linuxmint|pop) ;;
  *) c_warn "Distribución no probada (${ID:-?}). Se intentará con apt." ;;
esac
command -v apt-get >/dev/null || { c_err "Este instalador necesita apt (Debian/Ubuntu/Kali)."; exit 1; }

PKGS=(python3 python3-venv python3-pip git curl ca-certificates nmap libcap2-bin libimage-exiftool-perl)
MISSING=()
for p in "${PKGS[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || MISSING+=("$p"); done
if ((${#MISSING[@]})); then
  c_info "Paquetes del sistema que faltan: ${MISSING[*]}"
  if confirm "¿Instalarlos con apt?"; then
    $SUDO apt-get update -qq
    $SUDO apt-get install -y "${MISSING[@]}"
  else
    c_warn "Instálalos manualmente y vuelve a ejecutar el script."; exit 1
  fi
else
  c_info "Paquetes del sistema: OK"
fi

PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)' || { c_err "Se necesita Python 3.11+ (tienes $PYV)."; exit 1; }

# --- 2. Backend -------------------------------------------------------------
c_info "Creando entorno virtual del backend en backend/.venv (Python $PYV)"
[[ -d "$VENV" ]] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q -e "$ROOT/backend"
c_info "Backend instalado: $("$VENV/bin/nexus" --version)"

# --- 3. Frontend ------------------------------------------------------------
node_ok() {
  command -v node >/dev/null || return 1
  node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit((a>22||(a===22&&b>=12)||(a===20&&b>=19)||a===21)?0:1)'
}
FRONTEND_OK=false
if node_ok && ! command -v npm >/dev/null; then
  # En Kali/Debian, node y npm son paquetes distintos.
  c_warn "Node $(node --version) está instalado pero falta npm."
  if confirm "¿Instalar el paquete npm con apt?"; then
    $SUDO apt-get install -y npm
  fi
fi
if node_ok && command -v npm >/dev/null; then
  c_info "Compilando frontend con Node $(node --version) y npm $(npm --version)"
  (cd "$ROOT/frontend" && npm ci --no-audit --no-fund && npm run build) && FRONTEND_OK=true
elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  c_info "Node >= 20.19 con npm no encontrado: compilando el frontend dentro de un contenedor node:22-slim"
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$ROOT/frontend:/web" -w /web node:22-slim \
    sh -c "npm ci --no-audit --no-fund && npm run build" && FRONTEND_OK=true
fi
if ! $FRONTEND_OK; then
  c_warn "No se pudo compilar la interfaz web. Se necesita Node.js 20.19+/22.12+ con npm (sudo apt install nodejs npm)."
  c_warn "Después ejecuta: cd frontend && npm ci && npm run build   (o vuelve a lanzar este script)"
  c_warn "La instalación continúa: la API funcionará, pero la web mostrará una página de aviso."
fi

# --- 4. Configuración ---------------------------------------------------------
if [[ ! -f "$ROOT/.env" ]]; then
  cp "$ROOT/.env.example" "$ROOT/.env"
  chmod 600 "$ROOT/.env"
  c_info "Creado .env a partir de .env.example"
fi
"$VENV/bin/nexus" migrate

# --- 5. Privilegios de red para Nmap (opcional) -------------------------------
NMAP_BIN="$(readlink -f "$(command -v nmap)")"
if ! getcap "$NMAP_BIN" 2>/dev/null | grep -q cap_net_raw; then
  echo
  c_info "Nmap necesita privilegios de red para SYN scan, ARP y detección de SO."
  echo "    Opción recomendada: dar capacidades sólo al binario de nmap (NEXUS sigue sin ejecutarse como root):"
  echo "    sudo setcap cap_net_raw,cap_net_admin+eip $NMAP_BIN"
  echo "    Aviso: cualquier usuario local podrá usar nmap con esas capacidades."
  if confirm "¿Aplicar setcap ahora?"; then
    $SUDO setcap cap_net_raw,cap_net_admin+eip "$NMAP_BIN" && c_info "Capacidades aplicadas a $NMAP_BIN"
  else
    c_warn "Sin privilegios, NEXUS usará connect scan y desactivará la detección de SO."
  fi
fi

echo
c_info "Instalación completada."
echo "    Arrancar:        ./scripts/start.sh"
echo "    Abrir:           http://127.0.0.1:8700  (la primera vez se crea el administrador)"
echo "    Estado tools:    backend/.venv/bin/nexus tools"
