@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\ics\setup.ps1" %*
pause
