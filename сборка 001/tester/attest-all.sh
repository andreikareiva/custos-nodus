#!/usr/bin/env bash
# custos demo v0.0.1 — аттестация всех тестовых узлов на node-zero (белый IP 91.233.44.140).
# После этого владелец node-zero выполняет trust (см. node-zero/trust-pending.sh),
# и узлы попадают в белый список.
#
# Использование: ./attest-all.sh <бинарник> [node-zero-url]
set -euo pipefail
BIN="${1:-./custos_demo}"
NODE0="${2:-http://91.233.44.140:7501}"
export CUSTOS_DEMO=1

shopt -s nullglob
for d in nodes/node-*; do
  [ -d "$d" ] || continue
  id="$(sed -n 's/.*"node_id": *"\([^"]*\)".*/\1/p' "$d/custos_config.json" | head -1)"
  echo "== attest $id ($d) =="
  CUSTOS_HOME="$d" "$BIN" attest "$NODE0" || echo "  (не удалось — повторите позже)"
done
echo
echo "Готово. На узле-ноль выполните:  node-zero/trust-pending.sh"
