#!/usr/bin/env bash
# custos demo v0.0.1 — БРУТФОРС: запуск N тестовых узлов на машине тестировщика.
# Все узлы — demo-режим (без ключей), доверяют только node-zero на белом IP.
#
# Использование:
#   ./bruteforce.sh <бинарник> <N> [node-zero-url] [base-port]
# Пример:
#   ./bruteforce.sh ./custos_demo_mac_arm64 10 http://91.233.44.140:7501
#
# Остановить все узлы:  pkill -f custos_demo
set -euo pipefail
BIN="${1:-./custos_demo}"
N="${2:-5}"
NODE0="${3:-http://91.233.44.140:7501}"
BASE_PORT="${4:-7600}"

export CUSTOS_DEMO=1
mkdir -p nodes

for i in $(seq 1 "$N"); do
  d="nodes/node-$i"
  mkdir -p "$d/storage"
  port=$((BASE_PORT + i))
  cat > "$d/custos_config.json" <<JSON
{
  "storage_path": "$d/storage",
  "max_storage_mb": 512,
  "port": $port,
  "mode": "private",
  "node_id": "tester-$i",
  "trusted_nodes": ["node-zero"],
  "allowed_hosts": ["*"],
  "bind_host": "0.0.0.0",
  "demo_mode": true,
  "require_owner_sign": false,
  "key_mode": "card",
  "cipher": "aes-256-gcm",
  "node_policy": {"no_execute":true,"no_modify":true,"read_only_store":true,"metadata_ui_only":true,"no_exec_perms":true,"read_only_mount":true,"no_demo_bypass":false}
}
JSON
  CUSTOS_HOME="$d" "$BIN" serve > "$d/node.log" 2>&1 &
  echo "узел tester-$i: порт $port (pid $!)  лог: $d/node.log"
done

echo
echo "node-zero: $NODE0"
echo "отправка файла на node-zero:"
echo "  CUSTOS_DEMO=1 ./custos_demo push ./файл \"$NODE0\""
echo "остановить все узлы:  pkill -f custos_demo"
