# Start ARTEX-ICS on Windows.
#
#   powershell -ExecutionPolicy Bypass -File scripts\ics\run.ps1
#
# Starts the portable PostgreSQL server if it is not already listening, then
# launches the prebuilt artex.exe. It never compiles; use setup.ps1 -Mode
# rebuild / option 2 after changing backend or frontend code.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$PgBase = Join-Path $env:USERPROFILE "pg16"
$Pgsql = Join-Path $PgBase "pgsql"
$PgData = Join-Path $PgBase "data"
$PgLog = Join-Path $PgBase "pg.log"
$Exe = Join-Path $Root "artex.exe"
$ConfigPath = Join-Path $Root "config.yaml"
$Data = if ($env:ARTEX_DATA) { $env:ARTEX_DATA } else { Join-Path $env:USERPROFILE "artex-data" }

function Test-PgListening {
  try {
    $c = New-Object Net.Sockets.TcpClient
    $c.Connect("127.0.0.1", 5432)
    $c.Close()
    return $true
  } catch { return $false }
}

function Resolve-PgBin {
  if (Test-Path (Join-Path $Pgsql "bin\pg_ctl.exe")) { return (Join-Path $Pgsql "bin") }
  $cmd = Get-Command pg_ctl.exe -ErrorAction SilentlyContinue
  if ($cmd) { return (Split-Path -Parent $cmd.Source) }
  return ""
}

if (-not (Test-Path $Exe)) {
  throw "artex.exe not found. Run scripts\ics\setup.ps1 once (option 1) to install and build."
}

$ConfigJSON = Join-Path $Root "config.json"
if (-not (Test-Path $ConfigPath) -and -not (Test-Path $ConfigJSON)) {
  throw "config.yaml/config.json not found. Run scripts\ics\setup.ps1 once (option 1) to create the database and config."
}

if (-not (Test-PgListening)) {
  $bin = Resolve-PgBin
  if (-not $bin) {
    throw "PostgreSQL is not running and no pg_ctl was found. Run scripts\ics\setup.ps1 (option 1)."
  }
  if (-not (Test-Path (Join-Path $PgData "PG_VERSION"))) {
    throw "PostgreSQL cluster not initialized. Run scripts\ics\setup.ps1 (option 1)."
  }
  Write-Host "Starting PostgreSQL on 127.0.0.1:5432..."
  Start-Process -FilePath (Join-Path $bin "pg_ctl.exe") -ArgumentList @(
    "start", "-D", $PgData, "-l", $PgLog, "-o", '"-p 5432 -c listen_addresses=127.0.0.1"'
  ) -WindowStyle Hidden
  $deadline = (Get-Date).AddSeconds(30)
  while (-not (Test-PgListening) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
  if (-not (Test-PgListening)) { throw "PostgreSQL did not start; see $PgLog" }
}

if (Test-Path $ConfigPath) { $env:ARTEX_CONFIG = $ConfigPath }
New-Item -ItemType Directory -Force -Path $Data | Out-Null

Write-Host ""
Write-Host "ARTEX-ICS starting on http://127.0.0.1:8787  (data=$Data)"
Write-Host "Set the first admin password from the setup token printed in this console."
Write-Host "Run from an elevated shell if you need service control / debugger attach."
Write-Host ""
Set-Location $Root
& $Exe -addr "127.0.0.1:8787" -data "$Data" "-proxy=" "-exec-uid=-1"
