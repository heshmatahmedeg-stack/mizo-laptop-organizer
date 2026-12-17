@echo off
rem HESHmat AI Dashboard installer: copies the dashboard to a fixed
rem folder for this user and creates desktop and Start-menu shortcuts.
rem ExecutionPolicy Bypass here only lets this one local script run;
rem antivirus scanning stays fully on.
chcp 65001 >nul
title Install HESHmat AI Dashboard
if not exist "%~dp0install.ps1" goto :missing
if not exist "%~dp0server.ps1" goto :missing
if not exist "%~dp0index.html" goto :missing
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
echo.
echo If the dashboard window opened, you can close this window.
pause
exit /b 0
:missing
echo Dashboard files are missing. Unzip the package first, then run this file.
pause
exit /b 1
