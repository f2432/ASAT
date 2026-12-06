@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ASAT.ps1" -AuditProfile Full -Mode ADMIN
echo.
echo Exit code: %ERRORLEVEL%
pause
