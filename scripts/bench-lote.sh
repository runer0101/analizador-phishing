#!/usr/bin/env bash
# Genera 500 enlaces y mide el modo lote con el binario de release.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --quiet
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf 'url\n' > "$tmp/lote.csv"
for i in $(seq 1 500); do printf 'https://sitio%s.example/login\n' "$i" >> "$tmp/lote.csv"; done
inicio=$(date +%s%N)
target/release/phishing-analyzer --csv "$tmp/lote.csv" 2>"$tmp/resumen.txt"
fin=$(date +%s%N)
ms=$(( (fin - inicio) / 1000000 ))
cat "$tmp/resumen.txt"
echo "tiempo: ${ms} ms para 500 filas"
test "$ms" -lt 2000
