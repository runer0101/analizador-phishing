#!/usr/bin/env bash
# Sandbox del inspector dinámico: renderiza la página en un navegador real, sin red.
#
# Se hace en dos fases, cada una en su propia jaula:
#
#   1. CON RED    El inspector sigue el enlace, valida cada salto y guarda el cuerpo final.
#   2. SIN RED    Chromium abre ese archivo local y ejecuta su JavaScript, pero no tiene
#                 salida a ninguna parte: no puede llamar a casa ni mirar la red local.
#
# Resultado en el directorio de salida: `pagina.html`, `dom.html` y `captura.png`.
#
# Uso:
#   scripts/sandbox.sh https://ejemplo.test/enlace [directorio-de-salida]

set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
URL="${1:-}"
SALIDA="${2:-$PWD/sandbox-salida}"

if [ -z "$URL" ]; then
  echo "Uso: scripts/sandbox.sh URL [directorio-de-salida]" >&2
  exit 2
fi

if ! command -v bwrap >/dev/null 2>&1; then
  echo "sandbox.sh: falta bwrap (bubblewrap). Instálelo: sudo apt install bubblewrap" >&2
  exit 2
fi

if [ -x "$RAIZ/target/release/phishing-inspector" ]; then
  BIN="$RAIZ/target/release/phishing-inspector"
elif [ -x "$RAIZ/target/debug/phishing-inspector" ]; then
  BIN="$RAIZ/target/debug/phishing-inspector"
else
  echo "sandbox.sh: falta el binario. Compílelo con: cargo build --release" >&2
  exit 2
fi

# Navegador: se acepta CHROMIUM del entorno; si no, se buscan las rutas habituales.
CHROMIUM="${CHROMIUM:-}"
if [ -z "$CHROMIUM" ]; then
  for candidato in \
    "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux64/chrome \
    /usr/bin/chromium /usr/bin/chromium-browser /usr/bin/google-chrome; do
    if [ -x "$candidato" ]; then CHROMIUM="$candidato"; break; fi
  done
fi
if [ -z "${CHROMIUM:-}" ] || [ ! -x "$CHROMIUM" ]; then
  echo "sandbox.sh: no encuentro un navegador Chromium." >&2
  echo "  Instálelo o indique la ruta: CHROMIUM=/ruta/a/chrome scripts/sandbox.sh ..." >&2
  exit 2
fi
CHROMEDIR="$(dirname "$CHROMIUM")"

mkdir -p "$SALIDA"
SALIDA="$(cd "$SALIDA" && pwd)"

# ---------------------------------------------------------------- fase 1: con red
echo "1/2 · siguiendo el enlace (con red, destinos validados)"
bwrap \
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
  --ro-bind-try /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind-try /etc/resolv.conf /etc/resolv.conf \
  --ro-bind-try /etc/hosts /etc/hosts \
  --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf \
  --ro-bind-try /etc/ssl /etc/ssl \
  --ro-bind-try /etc/ca-certificates /etc/ca-certificates \
  --ro-bind-try /etc/pki /etc/pki \
  --bind "$SALIDA" "$SALIDA" \
  --ro-bind "$BIN" /inspector \
  /inspector --guardar-html "$SALIDA/pagina.html" "$URL"

# --------------------------------------------------------------- fase 2: sin red
echo "2/2 · renderizando en el navegador (sin red)"
bwrap \
  --unshare-all \
  --die-with-parent \
  --new-session \
  --cap-drop ALL \
  --clearenv \
  --setenv HOME /tmp \
  --setenv PATH /usr/bin:/bin \
  --dev /dev \
  --proc /proc \
  --tmpfs /tmp \
  --ro-bind /usr /usr \
  --ro-bind-try /bin /bin \
  --ro-bind-try /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind-try /usr/share/fonts /usr/share/fonts \
  --ro-bind "$SALIDA/pagina.html" /pagina.html \
  --ro-bind "$CHROMEDIR" /chrome \
  --bind "$SALIDA" "$SALIDA" \
  /chrome/chrome \
  --headless \
  --disable-gpu \
  --no-sandbox \
  --disable-dev-shm-usage \
  --disable-background-networking \
  --no-first-run \
  --virtual-time-budget=5000 \
  --window-size=1200,900 \
  --dump-dom \
  "file:///pagina.html" > "$SALIDA/dom.html"

# La captura va en una segunda pasada: Chrome no hace las dos cosas en una sola.
bwrap \
  --unshare-all \
  --die-with-parent \
  --new-session \
  --cap-drop ALL \
  --clearenv \
  --setenv HOME /tmp \
  --setenv PATH /usr/bin:/bin \
  --dev /dev \
  --proc /proc \
  --tmpfs /tmp \
  --ro-bind /usr /usr \
  --ro-bind-try /bin /bin \
  --ro-bind-try /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind-try /usr/share/fonts /usr/share/fonts \
  --ro-bind "$SALIDA/pagina.html" /pagina.html \
  --ro-bind "$CHROMEDIR" /chrome \
  --bind "$SALIDA" "$SALIDA" \
  /chrome/chrome \
  --headless \
  --disable-gpu \
  --no-sandbox \
  --disable-dev-shm-usage \
  --disable-background-networking \
  --no-first-run \
  --virtual-time-budget=5000 \
  --window-size=1200,900 \
  --screenshot="$SALIDA/captura.png" \
  "file:///pagina.html" > /dev/null 2>&1

echo
echo "Listo:"
echo "  $SALIDA/pagina.html    el HTML tal como lo sirvió el destino"
echo "  $SALIDA/dom.html       el DOM después de ejecutar su JavaScript"
echo "  $SALIDA/captura.png    cómo se ve la página"
echo
echo "Los formularios que pide la página:"
grep -oE '<form[^>]*|<input[^>]*name="[^"]*"' "$SALIDA/dom.html" | head -20 || echo "  (ninguno)"
