@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Dktx-Local.ps1" %*
if errorlevel 1 (
  echo.
  echo dktx exited with an error. Check Node.js 24+ installation or error details above.
  pause
)
