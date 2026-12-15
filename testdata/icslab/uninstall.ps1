# Stop and remove the ICSLab lab target.
$ErrorActionPreference = "SilentlyContinue"
& sc.exe stop ICSLab *> $null
& sc.exe delete ICSLab *> $null
Get-Process icslabd -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Recurse -Force "C:\ICSLab"
Write-Host "ICSLab removed"
