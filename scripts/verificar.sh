#!/usr/bin/env bash
# Verificación completa antes de presentar.
#
# Comprueba, en este equipo y sin tocar nada: que compila, que las pruebas pasan, que la
# demo estática funciona, que el sitio se sirve, que el inspector se niega a correr sin
# jaula y no alcanza la red local, que el sandbox renderiza, que el honeypot hace su
# demostración y que los dos repositorios están limpios y publicados.
#
# Uso:
#   scripts/verificar.sh            (todo; las pruebas con red se marcan)
#   scripts/verificar.sh --sin-red  (omite lo que necesita internet)

set -uo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HP="$(cd "$RAIZ/../honeypot-casero" 2>/dev/null && pwd || true)"
CON_RED=1
[ "${1:-}" = "--sin-red" ] && CON_RED=0

BIEN=0
MAL=0
AVISOS=0

ok()    { printf '  \033[32m✓\033[0m %s\n' "$1"; BIEN=$((BIEN + 1)); }
fallo() { printf '  \033[31m✗\033[0m %s\n' "$1"; MAL=$((MAL + 1)); }
aviso() { printf '  \033[33m!\033[0m %s\n' "$1"; AVISOS=$((AVISOS + 1)); }
titulo() { printf '\n\033[1m%s\033[0m\n' "$1"; }

# ------------------------------------------------------------------ entorno
titulo "Entorno"
for herramienta in cargo curl bwrap python3 git; do
  if command -v "$herramienta" >/dev/null 2>&1; then ok "$herramienta"; else fallo "falta $herramienta"; fi
done
if command -v node >/dev/null 2>&1; then ok "node"; else aviso "node no está (solo hace falta para el estrés del wasm)"; fi

# ------------------------------------------------------------------ analizador
titulo "Analizador estático"
cd "$RAIZ" || exit 1

if cargo build --release >/tmp/verif-build.txt 2>&1; then ok "compila en release"; else fallo "no compila (ver /tmp/verif-build.txt)"; fi

if cargo fmt -- --check >/dev/null 2>&1; then ok "formato"; else fallo "formato"; fi
if cargo clippy --all-targets -- -D warnings >/tmp/verif-clippy.txt 2>&1; then ok "clippy sin avisos"; else fallo "clippy (ver /tmp/verif-clippy.txt)"; fi

RESULTADO=$(cargo test 2>&1 | grep -E '^test result' | awk -F'[ ;]' '{s+=$4} END{print s+0}')
if [ "${RESULTADO:-0}" -ge 100 ]; then ok "$RESULTADO pruebas en verde"; else fallo "solo $RESULTADO pruebas"; fi

BIN="$RAIZ/target/release/phishing-analyzer"
if "$BIN" --demo --no-color 2>/dev/null | grep -q "🔴 ALTO"; then ok "la demostración da veredictos"; else fallo "la demostración no da veredictos"; fi
CASOS=$("$BIN" --demo --no-color 2>/dev/null | grep -cE '^(🔴|🟡|🟢)')
if [ "$CASOS" -eq 6 ]; then ok "seis casos en la demostración"; else fallo "$CASOS casos en vez de seis"; fi

if "$BIN" --json "http://paypa1.com/login/verify" 2>/dev/null | grep -q '"nivel":"alto"'; then ok "detecta el typosquatting de paypal"; else fallo "no detecta paypa1"; fi
if "$BIN" --json "https://googleapis.com/" 2>/dev/null | grep -q '"puntos":0'; then ok "no marca la infraestructura legítima"; else fallo "marca googleapis como fraude"; fi
if "$BIN" --json "http://tigo-premios.tk/" 2>/dev/null | grep -q '"nivel":"alto"'; then ok "detecta el phishing con marca local"; else fallo "no detecta tigo-premios.tk"; fi

"$BIN" --csv /tmp/verif-lote.csv >/dev/null 2>&1
printf 'url\nhttp://paypa1.com/login\n' > /tmp/verif-lote.csv
if "$BIN" --csv /tmp/verif-lote.csv >/dev/null 2>&1 && [ -s /tmp/verif-lote.resultado.csv ]; then ok "modo lote escribe el CSV"; else fallo "modo lote"; fi
rm -f /tmp/verif-lote.csv /tmp/verif-lote.resultado.csv

"$BIN" --csv /tmp/no-existe.csv >/dev/null 2>&1
if [ "$?" -eq 2 ]; then ok "error de uso devuelve 2"; else fallo "error de uso no devuelve 2"; fi

# ------------------------------------------------------------------ sitio
titulo "Sitio del navegador"
PUERTO=""
for candidato in 8791 8792 8793 8794 8795; do
  if ! (exec 3<>"/dev/tcp/127.0.0.1/$candidato") 2>/dev/null; then PUERTO=$candidato; break; fi
done
[ -z "$PUERTO" ] && PUERTO=8799
python3 -m http.server "$PUERTO" --bind 127.0.0.1 --directory "$RAIZ/site" >/dev/null 2>&1 &
SERVIDOR=$!
sleep 1
if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUERTO/")" = "200" ]; then ok "la página se sirve"; else fallo "la página no se sirve"; fi
if curl -s -o /dev/null -w '%{content_type}' "http://127.0.0.1:$PUERTO/phishing_analyzer.wasm" | grep -q 'application/wasm'; then ok "el wasm se sirve como application/wasm"; else fallo "el wasm no se sirve bien"; fi
if curl -s "http://127.0.0.1:$PUERTO/" | grep -q 'og:title'; then ok "tarjeta social presente"; else fallo "faltan metadatos og"; fi
if curl -s "http://127.0.0.1:$PUERTO/" | grep -qi 'inspector'; then ok "el sitio presenta el inspector"; else fallo "el sitio no menciona el inspector"; fi
kill $SERVIDOR 2>/dev/null

# ------------------------------------------------------------------ inspector
titulo "Inspector dinámico"
INSP="$RAIZ/target/release/phishing-inspector"
if [ -x "$INSP" ]; then ok "binario compilado"; else fallo "falta el binario"; fi

"$INSP" https://github.com/ >/dev/null 2>&1
if [ "$?" -eq 2 ]; then ok "se niega a correr sin aislador"; else fallo "corre sin aislador"; fi

"$RAIZ/scripts/aislar.sh" http://127.0.0.1:8080/ >/dev/null 2>&1
if [ "$?" -eq 2 ]; then ok "rechaza loopback"; else fallo "abre loopback"; fi
"$RAIZ/scripts/aislar.sh" http://169.254.169.254/ >/dev/null 2>&1
if [ "$?" -eq 2 ]; then ok "rechaza metadatos de nube"; else fallo "abre metadatos de nube"; fi

if [ "$CON_RED" -eq 1 ]; then
  sigue_redireccion() {
    timeout 60 "$RAIZ/scripts/aislar.sh" http://github.com/ 2>/dev/null | grep -q 'Destino final'
  }
  # Un hipo de red no debe contar como fallo, pero tampoco se da por bueno al primer intento.
  if sigue_redireccion || sigue_redireccion; then
    ok "sigue una redirección real (con red)"
  else
    aviso "no se pudo seguir la redirección real (¿sin red?)"
  fi
fi

# ------------------------------------------------------------------ sandbox
titulo "Sandbox sin red"
CHROMIUM="${CHROMIUM:-}"
if [ -z "$CHROMIUM" ]; then
  for candidato in "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux64/chrome /usr/bin/chromium /usr/bin/google-chrome; do
    [ -x "$candidato" ] && CHROMIUM="$candidato" && break
  done
fi
if [ -n "${CHROMIUM:-}" ] && [ -x "$CHROMIUM" ]; then
  ok "Chromium encontrado"
  if [ "$CON_RED" -eq 1 ]; then
    probar_sandbox() {
      rm -rf /tmp/verif-sandbox
      timeout 180 "$RAIZ/scripts/sandbox.sh" "http://httpbingo.org/forms/post" /tmp/verif-sandbox >/tmp/verif-sandbox.txt 2>&1 \
        && [ -s /tmp/verif-sandbox/pagina.html ] && [ -s /tmp/verif-sandbox/dom.html ] && [ -s /tmp/verif-sandbox/captura.png ]
    }
    if probar_sandbox || probar_sandbox; then
      ok "descarga, renderiza y captura"
    else
      aviso "el sandbox no completó esta vez (depende de red; ver /tmp/verif-sandbox.txt)"
    fi
  fi
else
  aviso "sin Chromium: el sandbox no se puede probar"
fi

# ------------------------------------------------------------------ honeypot
titulo "Honeypot"
if [ -n "$HP" ] && [ -f "$HP/Cargo.toml" ]; then
  cd "$HP" || exit 1
  if cargo build --release >/tmp/verif-hp-build.txt 2>&1; then ok "compila"; else fallo "no compila"; fi
  RESULTADO_HP=$(cargo test 2>&1 | grep -E '^test result' | awk -F'[ ;]' '{s+=$4} END{print s+0}')
  if [ "${RESULTADO_HP:-0}" -ge 50 ]; then ok "$RESULTADO_HP pruebas en verde"; else fallo "solo $RESULTADO_HP pruebas"; fi
  if SSH_PORT=2431 HTTP_PORT=8096 bash scripts/demo.sh 2>&1 | grep -q "Fin de la demo"; then ok "la demo completa"; else fallo "la demo falla"; fi
  if ./target/release/honeypot show --log logs/honeypot.jsonl 2>/dev/null | grep -q "Registro:"; then ok "el visor lee el registro"; else fallo "el visor falla"; fi
else
  aviso "no encuentro honeypot-casero junto a este repositorio"
fi

# ------------------------------------------------------------------ github
titulo "Repositorios publicados"
for repo in "$RAIZ" "$HP"; do
  if [ -z "$repo" ] || [ ! -d "$repo/.git" ]; then continue; fi
  nombre=$(basename "$repo")
  git -C "$repo" fetch -q origin 2>/dev/null
  pendientes=$(git -C "$repo" rev-list --count origin/main..HEAD 2>/dev/null || echo "?")
  sucios=$(git -C "$repo" status --porcelain | wc -l | tr -d ' ')
  if [ "$pendientes" = "0" ] && [ "$sucios" = "0" ]; then
    ok "$nombre limpio y al día con GitHub"
  else
    fallo "$nombre: $pendientes sin subir, $sucios archivos sin confirmar"
  fi
done

# ------------------------------------------------------------------ resumen
titulo "Resumen"
printf '  %s correcto(s), %s fallo(s), %s aviso(s)\n' "$BIEN" "$MAL" "$AVISOS"
if [ "$MAL" -eq 0 ]; then
  printf '\n  \033[32mTodo lo comprobado funciona.\033[0m\n'
  exit 0
fi
printf '\n  \033[31mHay %s cosa(s) que no funcionan: revíselas antes de presentar.\033[0m\n' "$MAL"
exit 1
