# ARTEX-ICS one-time setup / rebuild.
#
#   powershell -ExecutionPolicy Bypass -File scripts\ics\setup.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\ics\setup.ps1 -Mode init
#   powershell -ExecutionPolicy Bypass -File scripts\ics\setup.ps1 -Mode rebuild
#
# Option 1 (init): on a machine with only Go installed, this installs a portable
# PostgreSQL if no psql is present, creates the artex role/database, writes
# config.yaml with the matching credentials, installs a portable Node.js if npm
# is missing, builds the frontend, and builds artex.exe with the embedded UI.
# Option 2 (rebuild): rebuilds frontend + backend after code changes.
#
# Re-running init is safe: existing cluster/data/config are reused.
param(
  [ValidateSet("", "init", "rebuild")]
  [string]$Mode = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$PgVersion = "16.16"
$PgBase = Join-Path $env:USERPROFILE "pg16"
$PgZip = Join-Path $PgBase "pg.zip"
$Pgsql = Join-Path $PgBase "pgsql"
$PgData = Join-Path $PgBase "data"
$PgLog = Join-Path $PgBase "pg.log"
$PgUrl = "https://get.enterprisedb.com/postgresql/postgresql-$PgVersion-1-windows-x64-binaries.zip"
$DbName = "artex"
$DbUser = "artex"
$ConfigPath = Join-Path $Root "config.yaml"

function Write-Step([string]$Message) {
  Write-Host ""
  Write-Host "==> $Message" -ForegroundColor Cyan
}

function Test-PgListening {
  try {
    $c = New-Object Net.Sockets.TcpClient
    $c.Connect("127.0.0.1", 5432)
    $c.Close()
    return $true
  } catch { return $false }
}

function Resolve-PgBin {
  if (Test-Path (Join-Path $Pgsql "bin\psql.exe")) { return (Join-Path $Pgsql "bin") }
  $cmd = Get-Command psql.exe -ErrorAction SilentlyContinue
  if ($cmd) { return (Split-Path -Parent $cmd.Source) }
  return ""
}

function Ensure-Postgres {
  $bin = Resolve-PgBin
  if (-not $bin) {
    Write-Step "Installing portable PostgreSQL $PgVersion"
    New-Item -ItemType Directory -Force -Path $PgBase | Out-Null
    if (-not (Test-Path $PgZip)) {
      Write-Host "Downloading PostgreSQL $PgVersion (~360 MB)..."
      Invoke-WebRequest -Uri $PgUrl -OutFile $PgZip
    }
    Write-Host "Extracting..."
    & "$env:WINDIR\System32\tar.exe" -xf $PgZip -C $PgBase
    if (-not (Test-Path (Join-Path $Pgsql "bin\psql.exe"))) {
      throw "PostgreSQL extraction failed: $Pgsql\bin\psql.exe not found"
    }
    $bin = Join-Path $Pgsql "bin"
  }

  if (-not (Test-Path (Join-Path $PgData "PG_VERSION"))) {
    Write-Step "Initializing PostgreSQL cluster at $PgData"
    & (Join-Path $bin "initdb.exe") -D $PgData -U postgres --auth=trust --encoding=UTF8 | Out-Host
  }

  if (-not (Test-PgListening)) {
    Write-Step "Starting PostgreSQL on 127.0.0.1:5432"
    Start-Process -FilePath (Join-Path $bin "pg_ctl.exe") -ArgumentList @(
      "start", "-D", $PgData, "-l", $PgLog, "-o", '"-p 5432 -c listen_addresses=127.0.0.1"'
    ) -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-PgListening) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-PgListening)) { throw "PostgreSQL did not start; see $PgLog" }
  } else {
    Write-Host "PostgreSQL is already listening on 127.0.0.1:5432"
  }
  return $bin
}

function New-DbPassword {
  $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".ToCharArray()
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $bytes = New-Object byte[] 28
  $rng.GetBytes($bytes)
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $bytes) { [void]$sb.Append($chars[$b % $chars.Length]) }
  return $sb.ToString()
}

function Read-ExistingPassword {
  if (-not (Test-Path $ConfigPath)) { return "" }
  try {
    $text = Get-Content -Raw -Path $ConfigPath
    $m = [regex]::Match($text, '(?m)^\s*password:\s*(.+?)\s*$')
    if ($m.Success) { return $m.Groups[1].Value.Trim().Trim('"').Trim("'") }
  } catch { }
  return ""
}

function Ensure-Database([string]$Bin, [string]$Password) {
  Write-Step "Configuring PostgreSQL role/database ($DbUser/$DbName)"
  $psql = Join-Path $Bin "psql.exe"
  $existing = & $psql -h 127.0.0.1 -p 5432 -U postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname='$DbUser'"
  if (($existing | Out-String).Trim() -ne "1") {
    & $psql -h 127.0.0.1 -p 5432 -U postgres -v ON_ERROR_STOP=1 -c "CREATE ROLE $DbUser LOGIN PASSWORD '$Password'" | Out-Host
  } else {
    & $psql -h 127.0.0.1 -p 5432 -U postgres -v ON_ERROR_STOP=1 -c "ALTER ROLE $DbUser WITH LOGIN PASSWORD '$Password'" | Out-Host
  }
  $dbExists = & $psql -h 127.0.0.1 -p 5432 -U postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$DbName'"
  if (($dbExists | Out-String).Trim() -ne "1") {
    & $psql -h 127.0.0.1 -p 5432 -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $DbName OWNER $DbUser" | Out-Host
  }
  & $psql -h 127.0.0.1 -p 5432 -U postgres -v ON_ERROR_STOP=1 -c "GRANT ALL PRIVILEGES ON DATABASE $DbName TO $DbUser" | Out-Host

  # A database created by an earlier run may be owned by postgres, and modern
  # PostgreSQL revokes CREATE on the public schema from non-owners. Make artex
  # the database/schema owner and reassign existing application objects so the
  # automatic migrations can create/alter tables. This is idempotent.
  $initSQL = Join-Path $env:TEMP "artex_ics_init_$DbName.sql"
  $sql = @"
ALTER DATABASE $DbName OWNER TO $DbUser;
\connect $DbName
ALTER SCHEMA public OWNER TO $DbUser;
GRANT ALL ON SCHEMA public TO $DbUser;
DO `$`$
DECLARE r RECORD;
BEGIN
  FOR r IN
    SELECT c.relname, c.relkind
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public'
       AND c.relkind IN ('r','p','v','m')
       AND pg_get_userbyid(c.relowner) = 'postgres'
  LOOP
    IF r.relkind = 'v' THEN
      EXECUTE format('ALTER VIEW public.%I OWNER TO $DbUser', r.relname);
    ELSIF r.relkind = 'm' THEN
      EXECUTE format('ALTER MATERIALIZED VIEW public.%I OWNER TO $DbUser', r.relname);
    ELSE
      EXECUTE format('ALTER TABLE public.%I OWNER TO $DbUser', r.relname);
    END IF;
  END LOOP;
END
`$`$;
DO `$`$
DECLARE r RECORD;
BEGIN
  FOR r IN
    SELECT c.relname
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public'
       AND c.relkind = 'S'
       AND pg_get_userbyid(c.relowner) = 'postgres'
  LOOP
    EXECUTE format('ALTER SEQUENCE public.%I OWNER TO $DbUser', r.relname);
  END LOOP;
END
`$`$;
DO `$`$
DECLARE r RECORD;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS sig, p.prokind
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'public'
       AND p.prokind IN ('f','p')
       AND pg_get_userbyid(p.proowner) = 'postgres'
  LOOP
    IF r.prokind = 'p' THEN
      EXECUTE format('ALTER PROCEDURE %s OWNER TO $DbUser', r.sig);
    ELSE
      EXECUTE format('ALTER FUNCTION %s OWNER TO $DbUser', r.sig);
    END IF;
  END LOOP;
END
`$`$;
DO `$`$
DECLARE r RECORD;
BEGIN
  FOR r IN
    SELECT t.typname
      FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
     WHERE n.nspname = 'public'
       AND t.typtype = 'e'
       AND pg_get_userbyid(t.typowner) = 'postgres'
  LOOP
    EXECUTE format('ALTER TYPE public.%I OWNER TO $DbUser', r.typname);
  END LOOP;
END
`$`$;
"@
  [System.IO.File]::WriteAllText($initSQL, $sql, (New-Object System.Text.UTF8Encoding($false)))
  & $psql -h 127.0.0.1 -p 5432 -U postgres -v ON_ERROR_STOP=1 -f $initSQL | Out-Host
  Remove-Item -Force $initSQL -ErrorAction SilentlyContinue
}

function Write-Config([string]$Password) {
  Write-Step "Writing $ConfigPath"
  $yaml = @"
database:
  host: 127.0.0.1
  port: 5432
  user: $DbUser
  password: $Password
  dbname: $DbName
  sslmode: disable
"@
  # Write UTF-8 WITHOUT a BOM: the YAML config loader treats a BOM as content
  # in Windows PowerShell 5.1's Set-Content -Encoding UTF8 output.
  [System.IO.File]::WriteAllText($ConfigPath, $yaml, (New-Object System.Text.UTF8Encoding($false)))
}

function Ensure-Node {
  $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
  if ($npm) { return }
  $nodeRoot = Join-Path $env:USERPROFILE "nodejs"
  $existing = Get-ChildItem -Path $nodeRoot -Filter "node.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($existing) {
    $env:Path = "$($existing.DirectoryName);$env:Path"
    Write-Host "Using portable Node.js at $($existing.DirectoryName)"
    return
  }
  Write-Step "Installing portable Node.js (npm is required to build the frontend)"
  New-Item -ItemType Directory -Force -Path $nodeRoot | Out-Null
  $index = Invoke-RestMethod -Uri "https://nodejs.org/dist/index.json"
  $lts = $index | Where-Object { $_.lts -ne $false } | Select-Object -First 1
  if (-not $lts) { throw "Could not determine the latest Node.js LTS release" }
  $ver = $lts.version
  $zip = Join-Path $nodeRoot "node-$ver-win-x64.zip"
  if (-not (Test-Path $zip)) {
    Write-Host "Downloading Node.js $ver..."
    Invoke-WebRequest -Uri "https://nodejs.org/dist/$ver/node-$ver-win-x64.zip" -OutFile $zip
  }
  & "$env:WINDIR\System32\tar.exe" -xf $zip -C $nodeRoot
  $nodeDir = Join-Path $nodeRoot "node-$ver-win-x64"
  if (-not (Test-Path (Join-Path $nodeDir "npm.cmd"))) { throw "Node.js extraction failed: $nodeDir\npm.cmd not found" }
  $env:Path = "$nodeDir;$env:Path"
}

function Build-Frontend {
  Ensure-Node
  Write-Step "Building the frontend (web/out)"
  Push-Location (Join-Path $Root "web")
  try {
    if (-not (Test-Path "node_modules")) {
      Write-Host "Installing npm dependencies..."
      & npm.cmd ci --ignore-scripts
      if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    }
    $env:NEXT_EXPORT = "1"
    & npm.cmd run build
    Remove-Item Env:NEXT_EXPORT -ErrorAction SilentlyContinue
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
  } finally {
    Pop-Location
  }
  Write-Step "Embedding frontend assets into server/webui/dist"
  $dist = Join-Path $Root "server\webui\dist"
  if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
  New-Item -ItemType Directory -Force -Path $dist | Out-Null
  Copy-Item -Path (Join-Path $Root "web\out\*") -Destination $dist -Recurse -Force
}

function Build-Backend {
  Write-Step "Building artex.exe with the embedded UI"
  Push-Location $Root
  try {
    & go build -tags embedui -trimpath -o "artex.exe" ./cmd/artex
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
  } finally {
    Pop-Location
  }
  $exe = Join-Path $Root "artex.exe"
  if (-not (Test-Path $exe)) { throw "Build finished but $exe was not produced" }
  Write-Host "Built $exe"
}

if (-not $Mode) {
  Write-Host "ARTEX-ICS setup"
  Write-Host "  1) Initial installation (database + frontend + backend)"
  Write-Host "  2) Rebuild (frontend + backend only)"
  $choice = Read-Host "Choose [1/2]"
  if ($choice -eq "2") { $Mode = "rebuild" } else { $Mode = "init" }
}

if ($Mode -eq "init") {
  $bin = Ensure-Postgres
  $password = Read-ExistingPassword
  if (-not $password) { $password = New-DbPassword }
  Ensure-Database $bin $password
  Write-Config $password
  Build-Frontend
  Build-Backend
  New-Item -ItemType Directory -Force -Path (Join-Path $env:USERPROFILE "artex-data") | Out-Null
  Write-Step "Initial setup complete"
  Write-Host "Start the platform with:"
  Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\ics\run.ps1"
} elseif ($Mode -eq "rebuild") {
  Build-Frontend
  Build-Backend
  Write-Step "Rebuild complete"
}
