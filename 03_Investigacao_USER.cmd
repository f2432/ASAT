@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ASAT.ps1" -Perfil Investigacao -Modo USER
echo.
echo Codigo de saida: %ERRORLEVEL%
pause
