@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Scripts\ASAT.ps1" -AuditProfile Quick -Mode USER
echo.
echo Exit code: %ERRORLEVEL%
pause
