# Portable PostgreSQL 16 for the Windows analysis VM (no admin/service required).
#
#   powershell -ExecutionPolicy Bypass -File scripts\ics\setup-postgres.ps1
#
# Installs to %USERPROFILE%\pg16, initializes a trust-auth cluster on
# 127.0.0.1:5432, and starts it. Re-running is safe: an existing data dir is
# reused and the server is only started when it is not already listening.
$ErrorActionPreference = "Stop"
$Version = "16.16"
$Base = Join-Path $env:USERPROFILE "pg16"
$Zip = Join-Path $Base "pg.zip"
$Pgsql = Join-Path $Base "pgsql"
$Data = Join-Path $Base "data"
$Log = Join-Path $Base "pg.log"
$Url = "https://get.enterprisedb.com/postgresql/postgresql-$Version-1-windows-x64-binaries.zip"

New-Item -ItemType Directory -Force -Path $Base | Out-Null

function Test-PgListening {
  try {
    $c = New-Object Net.Sockets.TcpClient
    $c.Connect("127.0.0.1", 5432)
    $c.Close()
    return $true
  } catch { return $false }
}

if (Test-PgListening) {
  Write-Host "PostgreSQL is already listening on 127.0.0.1:5432"
} else {
  if (-not (Test-Path (Join-Path $Pgsql "bin\pg_ctl.exe"))) {
    if (-not (Test-Path $Zip)) {
      Write-Host "Downloading PostgreSQL $Version binaries (about 360 MB)..."
      Invoke-WebRequest -Uri $Url -OutFile $Zip
    }
    Write-Host "Extracting..."
    & "$env:WINDIR\System32\tar.exe" -xf $Zip -C $Base
  }
  if (-not (Test-Path (Join-Path $Data "PG_VERSION"))) {
    Write-Host "Initializing cluster at $Data"
    & (Join-Path $Pgsql "bin\initdb.exe") -D $Data -U postgres --auth=trust --encoding=UTF8 | Out-Host
  }
  Write-Host "Starting PostgreSQL..."
  Start-Process -FilePath (Join-Path $Pgsql "bin\pg_ctl.exe") -ArgumentList @(
    "start", "-D", $Data, "-l", $Log, "-o", '"-p 5432 -c listen_addresses=127.0.0.1"'
  ) -WindowStyle Hidden
  $deadline = (Get-Date).AddSeconds(30)
  while (-not (Test-PgListening) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
  if (-not (Test-PgListening)) { throw "PostgreSQL did not start; see $Log" }
}

$env:PGPASSWORD = ""
& (Join-Path $Pgsql "bin\psql.exe") -h 127.0.0.1 -p 5432 -U postgres -c "SELECT version();" | Out-Host
Write-Host ""
Write-Host "PostgreSQL ready. Use this DSN for ARTEX-ICS:"
Write-Host '  $env:ARTEX_PG_DSN = "postgres://postgres@127.0.0.1:5432/artex?sslmode=disable"'
Write-Host "The artex database is created automatically on first server start."
