@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ASAT.ps1" -AuditProfile Investigation -Mode USER
echo.
echo Exit code: %ERRORLEVEL%
pause
