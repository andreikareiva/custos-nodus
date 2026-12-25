#!/usr/bin/env bash
# custos demo v0.0.1 — допуск в белый список всех ожидающих аттестаций.
# Запускать на машине node-zero (в каталоге node-zero).
#
# Использование: ./trust-pending.sh [бинарник]
set -euo pipefail
BIN="${1:-../debian/custos_demo_linux_amd64}"
export CUSTOS_DEMO=1
PEND="${CUSTOS_HOME:-.}/attest_pending.json"

if [ ! -f "$PEND" ]; then
  echo "нет $PEND — никто ещё не аттестовался"
  exit 0
fi

echo "== ожидающие аттестации =="
"$BIN" pending || true

ids="$(grep -o '"node_id": *"[^"]*"' "$PEND" | sed 's/.*"\([^"]*\)"$/\1/')"
for id in $ids; do
  echo "== trust $id =="
  "$BIN" trust "$id" || true
done

echo
echo "== trusted_nodes =="
grep -A30 '"trusted_nodes"' custos_config.json 2>/dev/null | head -30 || true
