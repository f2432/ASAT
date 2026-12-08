@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Scripts\ASAT.ps1" -AuditProfile Investigation -Mode ADMIN
echo.
echo Exit code: %ERRORLEVEL%
pause
