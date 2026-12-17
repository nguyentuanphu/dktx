@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Deploy-To-Linux-Vps.ps1" %*
if errorlevel 1 (
  echo.
  echo Deployment did not complete. Check Tailscale connectivity and SSH prompt output above.
  pause
)
