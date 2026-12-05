#!/usr/bin/env bash
# Ejecuta el inspector dinámico dentro de un aislador.
#
# El inspector abre conexiones hacia servidores de un atacante, así que no debe ver los
# archivos de quien lo usa ni el resto del sistema. Este script lo confina con bwrap:
# espacio de procesos propio, usuario propio, sin HOME, sin la red local accesible más
# allá de lo que el propio binario permita (y solo permite http/https públicos).
#
# Uso:
#   scripts/aislar.sh https://ejemplo.test/enlace [--json]
#
# Requiere `bwrap` (paquete bubblewrap). Si no está, no se ejecuta nada: mejor un error
# claro que un análisis sin jaula.

set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v bwrap >/dev/null 2>&1; then
  echo "aislar.sh: falta bwrap (bubblewrap)." >&2
  echo "  Debian/Ubuntu: sudo apt install bubblewrap" >&2
  echo "  Fedora:        sudo dnf install bubblewrap" >&2
  echo "  Sin él, el inspector no se ejecuta: abre conexiones y necesita jaula." >&2
  exit 2
fi

if [ -x "$RAIZ/target/release/phishing-inspector" ]; then
  BIN="$RAIZ/target/release/phishing-inspector"
elif [ -x "$RAIZ/target/debug/phishing-inspector" ]; then
  BIN="$RAIZ/target/debug/phishing-inspector"
else
  echo "aislar.sh: falta el binario. Compílelo con:" >&2
  echo "  cargo build --release" >&2
  exit 2
fi

if [ "$#" -eq 0 ]; then
  echo "Uso: scripts/aislar.sh URL [--json]" >&2
  exit 2
fi

# Argumentos del sistema que hacen falta dentro de la jaula para resolver DNS y validar
# TLS. Se montan en solo lectura y solo si existen.
BINDINGS=(
  --ro-bind-try /etc/resolv.conf /etc/resolv.conf
  --ro-bind-try /etc/hosts /etc/hosts
  --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf
  --ro-bind-try /etc/ssl /etc/ssl
  --ro-bind-try /etc/ca-certificates /etc/ca-certificates
  --ro-bind-try /etc/pki /etc/pki
)

exec bwrap \
  --unshare-all \
  --share-net \
  --die-with-parent \
  --new-session \
  --cap-drop ALL \
  --clearenv \
  --setenv PHISHING_INSPECTOR_AISLADO 1 \
  --setenv PATH /usr/bin:/bin \
  --dev /dev \
  --proc /proc \
  --tmpfs /tmp \
  --ro-bind /usr /usr \
  --ro-bind-try /bin /bin \
  --ro-bind-try /sbin /sbin \
  --ro-bind-try /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  "${BINDINGS[@]}" \
  --ro-bind "$BIN" /inspector \
  /inspector "$@"
