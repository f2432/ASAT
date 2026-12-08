@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Scripts\ASAT.ps1" -AuditProfile Investigation -Mode USER
echo.
echo Exit code: %ERRORLEVEL%
pause
