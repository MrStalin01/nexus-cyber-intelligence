#!/usr/bin/env bash
# Configura el helper que permite a NEXUS instalar/actualizar/desinstalar paquetes apt de herramientas
# SIN ejecutar NEXUS como root. Crea:
#   /usr/local/lib/nexus/nexus-pkg-helper   (root, 0755)
#   /etc/nexus/pkg-allowlist                (root, 0644) — sólo los paquetes declarados en los manifiestos
#   /etc/sudoers.d/nexus-pkg-helper         (root, 0440) — NOPASSWD sólo para ese helper
# Ejecuta de nuevo este script tras actualizar NEXUS para refrescar la lista blanca.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
USER_NAME="${SUDO_USER:-$USER}"
NEXUS="$ROOT/backend/.venv/bin/nexus"
[[ -x "$NEXUS" ]] || { echo "Ejecuta antes scripts/install-linux.sh" >&2; exit 1; }

ALLOW="$("$NEXUS" pkg-allowlist)"
echo "Se configurará el helper de paquetes para el usuario: $USER_NAME"
echo "Paquetes permitidos:"; echo "$ALLOW" | sed 's/^/  - /'
read -r -p "¿Continuar? [s/N] " ans
[[ "$ans" =~ ^[sSyY]$ ]] || exit 0

sudo install -d -o root -g root -m 0755 /usr/local/lib/nexus /etc/nexus
sudo install -o root -g root -m 0755 "$ROOT/scripts/nexus-pkg-helper" /usr/local/lib/nexus/nexus-pkg-helper
echo "$ALLOW" | sudo tee /etc/nexus/pkg-allowlist >/dev/null
sudo chown root:root /etc/nexus/pkg-allowlist && sudo chmod 0644 /etc/nexus/pkg-allowlist
TMP="$(mktemp)"
echo "$USER_NAME ALL=(root) NOPASSWD: /usr/local/lib/nexus/nexus-pkg-helper" > "$TMP"
sudo visudo -cf "$TMP" >/dev/null
sudo install -o root -g root -m 0440 "$TMP" /etc/sudoers.d/nexus-pkg-helper
rm -f "$TMP"
sudo -n /usr/local/lib/nexus/nexus-pkg-helper check >/dev/null && echo "Helper configurado. Reinicia NEXUS y usa «Instalar» en el Tool Manager."
