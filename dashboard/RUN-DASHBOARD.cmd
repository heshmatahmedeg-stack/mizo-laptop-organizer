@echo off
rem HESHmat AI Dashboard launcher: runs the local dashboard server.ps1 next to this file.
rem ExecutionPolicy Bypass here only lets this one local script run; antivirus scanning stays fully on.
chcp 65001 >nul
title HESHmat AI Dashboard
if not exist "%~dp0server.ps1" goto :missing
if not exist "%~dp0index.html" goto :missing
echo Starting HESHmat AI Dashboard... your browser will open.
echo Keep this window open while using the dashboard. Close it to stop.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0server.ps1"
pause
exit /b 0
:missing
echo Dashboard files are missing. Unzip the package first, then run this file.
pause
exit /b 1
