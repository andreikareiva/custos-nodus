# custos demo v0.0.1 - запуск ОДНОГО тестового узла (Windows).
# node-zero на белом IP: 91.233.44.140.
#
# Запуск:
#   powershell -ExecutionPolicy Bypass -File .\run-node.ps1 -Bin .\custos_demo.exe -Index 1
param(
  [string]$Bin = ".\custos_demo.exe",
  [int]$Index = 1,
  [string]$Node0 = "http://91.233.44.140:7501",
  [int]$BasePort = 7600
)
$ErrorActionPreference = "Stop"
$env:CUSTOS_DEMO = "1"
$d = "nodes\node-$Index"
New-Item -ItemType Directory -Force -Path "$d\storage" | Out-Null
$port = $BasePort + $Index
$sd = ("$d/storage").Replace('\', '/')
$cfg = @"
{
  "storage_path": "$sd",
  "max_storage_mb": 512,
  "port": $port,
  "mode": "private",
  "node_id": "tester-$Index",
  "trusted_nodes": ["node-zero"],
  "allowed_hosts": ["*"],
  "bind_host": "0.0.0.0",
  "demo_mode": true,
  "require_owner_sign": false,
  "key_mode": "card",
  "cipher": "aes-256-gcm",
  "node_policy": {"no_execute":true,"no_modify":true,"read_only_store":true,"metadata_ui_only":true,"no_exec_perms":true,"read_only_mount":true,"no_demo_bypass":false}
}
"@
Set-Content -Path "$d\custos_config.json" -Value $cfg -Encoding UTF8
$env:CUSTOS_HOME = (Resolve-Path $d).Path
Write-Host "node-zero: $Node0"
Write-Host "узел tester-$Index: порт $port (CUSTOS_HOME=$env:CUSTOS_HOME)"
& $Bin serve
