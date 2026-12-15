# Deprecated: kept for compatibility. Use setup.ps1 (option 1 / -Mode init)
# or run.ps1. This wrapper initializes PostgreSQL, writes config.yaml and builds
# the frontend + backend.
$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "setup.ps1") -Mode init
