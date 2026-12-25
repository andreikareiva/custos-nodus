#!/usr/bin/env bash
# custos demo v0.0.1 — запуск ОДНОГО тестового узла.
# Использование: ./run-node.sh <бинарник> <индекс> [node-zero-url] [base-port]
set -euo pipefail
BIN="${1:-./custos_demo}"
IDX="${2:-1}"
NODE0="${3:-http://91.233.44.140:7501}"
BASE_PORT="${4:-7600}"

export CUSTOS_DEMO=1
d="nodes/node-$IDX"
mkdir -p "$d/storage"
port=$((BASE_PORT + IDX))
cat > "$d/custos_config.json" <<JSON
{
  "storage_path": "$d/storage",
  "max_storage_mb": 512,
  "port": $port,
  "mode": "private",
  "node_id": "tester-$IDX",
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
echo "node-zero: $NODE0"
echo "узел tester-$IDX: порт $port (CUSTOS_HOME=$d)"
exec env CUSTOS_HOME="$d" "$BIN" serve
