#!/usr/bin/env bash
# Genera el QR estático de la demo. Se ejecuta a mano; no es una dependencia del crate.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p site/img
qrencode -o site/img/qr-demo.png -s 24 -m 4 -l H \
  "https://runer0101.github.io/analizador-phishing/"
file site/img/qr-demo.png
