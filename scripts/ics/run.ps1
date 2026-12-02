# Build and run ARTEX-ICS on Windows (native, local analysis VM).
#
#   powershell -ExecutionPolicy Bypass -File scripts\ics\run.ps1
#
# Prerequisites: PostgreSQL (setup-postgres.ps1) and Go 1.26+. Run from an
# elevated shell if you need service control / debugger attach.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $env:ARTEX_PG_DSN) {
  $env:ARTEX_PG_DSN = "postgres://postgres@127.0.0.1:5432/artex?sslmode=disable"
}
$Data = if ($env:ARTEX_DATA) { $env:ARTEX_DATA } else { Join-Path $env:USERPROFILE "artex-data" }
New-Item -ItemType Directory -Force -Path $Data | Out-Null

Set-Location $Root
Write-Host "Building artex.exe..."
go build -o artex.exe ./cmd/artex
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

Write-Host "Starting ARTEX-ICS on http://127.0.0.1:8787  (data=$Data)"
Write-Host "Set the first admin password from the setup token printed in this console."
& (Join-Path $Root "artex.exe") -addr "127.0.0.1:8787" -data $Data -proxy "" -exec-uid -1
