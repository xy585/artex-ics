# Install ICSLab to C:\ICSLab for local lab analysis.
# Run from an elevated PowerShell to register the Windows service; without
# elevation it installs the files and starts a console process instead.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dst = "C:\ICSLab"
$exe = Join-Path $root "icslabd.exe"
if (-not (Test-Path $exe)) { throw "icslabd.exe not found; run build.ps1 first" }

New-Item -ItemType Directory -Force -Path $dst, (Join-Path $dst "samples"), (Join-Path $dst "logs"), (Join-Path $dst "config") | Out-Null
Copy-Item $exe (Join-Path $dst "icslabd.exe") -Force
if (Test-Path (Join-Path $root "icslabd.pdb")) { Copy-Item (Join-Path $root "icslabd.pdb") (Join-Path $dst "icslabd.pdb") -Force }
Copy-Item (Join-Path $root "icslab.ini") (Join-Path $dst "icslab.ini") -Force
Copy-Item (Join-Path $root "samples\*") (Join-Path $dst "samples") -Force -ErrorAction SilentlyContinue
Write-Host "Installed files to $dst"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin) {
  & sc.exe query ICSLab *> $null
  if ($LASTEXITCODE -ne 0) {
    & sc.exe create ICSLab binPath= "`"$dst\icslabd.exe`" --service" start= auto DisplayName= "ICSLab Simulator"
  }
  & sc.exe start ICSLab
  Write-Host "ICSLab service started"
} else {
  Start-Process -FilePath (Join-Path $dst "icslabd.exe") -ArgumentList "--console" -WindowStyle Hidden
  Start-Sleep -Seconds 1
  Write-Host "Started ICSLab in console mode (not elevated; service registration skipped)"
}
Write-Host "Check: Get-NetTCPConnection -LocalPort 9555 -State Listen"
