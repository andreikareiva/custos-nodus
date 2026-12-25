# custos demo v0.0.1 - аттестация всех тестовых узлов на node-zero (Windows).
# node-zero на белом IP: 91.233.44.140.
# После этого владелец node-zero выполняет trust (node-zero\trust-pending.ps1).
#
# Запуск: powershell -ExecutionPolicy Bypass -File .\attest-all.ps1 -Bin ..\windows\custos_demo.exe
param(
  [string]$Bin = ".\custos_demo.exe",
  [string]$Node0 = "http://91.233.44.140:7501"
)
$ErrorActionPreference = "Stop"
$env:CUSTOS_DEMO = "1"
Get-ChildItem -Path "nodes" -Directory -Filter "node-*" | ForEach-Object {
  $d = $_.FullName
  $cfgPath = Join-Path $d "custos_config.json"
  $id = (Select-String -Path $cfgPath -Pattern '"node_id":\s*"([^"]*)"').Matches[0].Groups[1].Value
  Write-Host "== attest $id ($d) =="
  $env:CUSTOS_HOME = $d
  try { & $Bin attest $Node0 } catch { Write-Host "  (не удалось — повторите позже)" }
}
Write-Host ""
Write-Host "Готово. На узле-ноль выполните:  node-zero\trust-pending.ps1"
