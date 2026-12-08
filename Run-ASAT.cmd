@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Scripts\Start-ASAT.ps1" %*
set "asat_exit=%ERRORLEVEL%"
echo.
echo ASAT exit code: %asat_exit%
pause
exit /b %asat_exit%
