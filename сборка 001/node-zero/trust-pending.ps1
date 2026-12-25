# custos demo v0.0.1 - допуск в белый список всех ожидающих аттестаций (Windows).
# Запускать на машине node-zero (в каталоге node-zero).
#
# Запуск: powershell -ExecutionPolicy Bypass -File .\trust-pending.ps1 -Bin ..\windows\custos_demo.exe
param(
  [string]$Bin = "..\windows\custos_demo.exe"
)
$ErrorActionPreference = "Stop"
$env:CUSTOS_DEMO = "1"
$homeDir = if ($env:CUSTOS_HOME) { $env:CUSTOS_HOME } else { (Get-Location).Path }
$pend = Join-Path $homeDir "attest_pending.json"

if (-not (Test-Path $pend)) {
  Write-Host "нет $pend — никто ещё не аттестовался"
  exit 0
}

Write-Host "== ожидающие аттестации =="
& $Bin pending

$json = Get-Content $pend -Raw
$ids = [regex]::Matches($json, '"node_id":\s*"([^"]*)"') | ForEach-Object { $_.Groups[1].Value }
foreach ($id in $ids) {
  Write-Host "== trust $id =="
  try { & $Bin trust $id } catch { Write-Host "  ($id — ошибка допуска)" }
}

Write-Host ""
Write-Host "== trusted_nodes =="
Select-String -Path (Join-Path $homeDir "custos_config.json") -Pattern "trusted_nodes" -Context 0,30 | ForEach-Object { $_.Line; $_.Context.PostContext }
