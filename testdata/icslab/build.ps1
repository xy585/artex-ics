# Build ICSLab with the installed Visual Studio C++ toolchain.
# Usage: powershell -ExecutionPolicy Bypass -File .\build.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { $vswhere = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe" }
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found; install Visual Studio with the C++ workload" }
$vs = & "$vswhere" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw "Visual Studio C++ tools not found" }
$vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }
$src = Join-Path $root "src\icslabd.c"
$out = Join-Path $root "icslabd.exe"
# /Od keeps the vulnerable calls visible; /Zi produces a PDB so a debugger can
# resolve handle_import/handle_project by name. /GS- keeps the overflow observable.
$cmd = "`"$vcvars`" >nul && cl /nologo /Od /Zi /GS- /utf-8 /D_CRT_SECURE_NO_WARNINGS /Fe:`"$out`" `"$src`" ws2_32.lib advapi32.lib /link /DEBUG"
Write-Host "Building $out"
cmd /c $cmd
if ($LASTEXITCODE -ne 0) { throw "build failed with exit code $LASTEXITCODE" }
Write-Host "Built $out"
