# custos demo v0.0.1 - БРУТФОРС (Windows): запуск N тестовых узлов.
# Все узлы — demo-режим (без ключей), доверяют только node-zero на белом IP 91.233.44.140.
#
# Запуск:
#   powershell -ExecutionPolicy Bypass -File .\bruteforce.ps1 -Bin .\custos_demo.exe -N 10
#
# Остановить все узлы:  Get-Process custos_demo | Stop-Process -Force
param(
  [string]$Bin = ".\custos_demo.exe",
  [int]$N = 5,
  [string]$Node0 = "http://91.233.44.140:7501",
  [int]$BasePort = 7600
)
$ErrorActionPreference = "Stop"
$env:CUSTOS_DEMO = "1"
New-Item -ItemType Directory -Force -Path "nodes" | Out-Null

for ($i = 1; $i -le $N; $i++) {
  $d = "nodes\node-$i"
  New-Item -ItemType Directory -Force -Path "$d\storage" | Out-Null
  $port = $BasePort + $i
  $sd = ("$d/storage").Replace('\', '/')
  $cfg = @"
{
  "storage_path": "$sd",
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
"@
  Set-Content -Path "$d\custos_config.json" -Value $cfg -Encoding UTF8
  $home = (Resolve-Path $d).Path
  $env:CUSTOS_HOME = $home
  Start-Process -FilePath $Bin -ArgumentList "serve" -WorkingDirectory (Get-Location).Path `
    -RedirectStandardOutput "$home\node.log" -RedirectStandardError "$home\node.err" -WindowStyle Hidden | Out-Null
  Write-Host "узел tester-$i: порт $port (CUSTOS_HOME=$home)"
}

Write-Host ""
Write-Host "node-zero: $Node0"
Write-Host "отправить файл на node-zero:  .\custos_demo.exe push .\файл $Node0"
Write-Host "остановить все узлы:          Get-Process custos_demo | Stop-Process -Force"
