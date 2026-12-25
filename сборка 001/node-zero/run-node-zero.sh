#!/usr/bin/env bash
# custos demo v0.0.1 — запуск node-zero на Debian (белый IP 91.233.44.140).
# Узел-ноль слушает все интерфейсы на порту 7501 (см. custos_config.json).
#
# Использование:  ./run-node-zero.sh [путь-к-бинарнику]
#   по умолчанию: ../debian/custos_demo_linux_amd64
set -euo pipefail
cd "$(dirname "$0")"
BIN="${1:-../debian/custos_demo_linux_amd64}"
[ -f "$BIN" ] || { echo "нет бинарника: $BIN"; exit 1; }
chmod +x "$BIN" 2>/dev/null || true
export CUSTOS_DEMO=1
echo "[node-zero] Debian: $BIN serve (порт 7501, режим private, белый список через attest/trust)"
exec "$BIN" serve
