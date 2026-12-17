@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Dktx-Local.ps1" %*
if errorlevel 1 (
  echo.
  echo HNMO VPS Remote (HVR) exited with an error. Check Node.js 24+ or .NET 10 installation above.
  pause
)
