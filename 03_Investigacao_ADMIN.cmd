@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ASAT.ps1" -Perfil Investigacao -Modo ADMIN
echo.
echo Codigo de saida: %ERRORLEVEL%
pause
