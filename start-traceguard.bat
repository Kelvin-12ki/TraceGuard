@echo off
setlocal
cd /d "%~dp0"

start "TraceGuard Backend" cmd /k npm run launch
timeout /t 2 /nobreak >nul
start "" http://localhost:3000

endlocal
