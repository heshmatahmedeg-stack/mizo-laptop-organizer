@echo off
chcp 65001 >nul
title تثبيت منظم اللاب
setlocal EnableDelayedExpansion
for /f "tokens=2*" %%a in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v Desktop 2^>nul') do set "DESKTOP=%%b"
call set "DESKTOP=%DESKTOP%"
if not defined DESKTOP set "DESKTOP=%USERPROFILE%\Desktop"
set "LOG=%DESKTOP%\install-log.txt"
echo بدء التثبيت %DATE% %TIME% > "%LOG%"
echo مجلد التشغيل: %~dp0 >> "%LOG%"
echo سطح المكتب: %DESKTOP% >> "%LOG%"
echo.
echo ============================================
echo   تثبيت «منظم اللاب» - ميزو
echo ============================================
echo.
set "RC=1"
set "FILES_OK="
if exist "%~dp0install.ps1" if exist "%~dp0app\mizo-organizer.ps1" if exist "%~dp0app\launcher.ps1" if exist "%~dp0app\open-organizer.vbs" set "FILES_OK=1"
if defined FILES_OK (
    echo ملفات التثبيت موجودة، بنبدأ...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" 2>>"%LOG%"
    set "RC=!ERRORLEVEL!"
) else (
    echo ملفات البرنامج ناقصة جنب المثبّت >> "%LOG%"
    echo استنى! ملفات البرنامج مش موجودة جنب المثبّت.
    echo ده بيحصل لو شغّلت المثبّت من جوه ملف الـzip على طول.
    echo الحل: اقفل النافذة دي، ودوس كليك يمين على ملف الـzip واختار
    echo «استخراج الكل» عشان تفك ضغط الملف كله في مجلد واحد،
    echo وبعدين شغّل «ثبّت-منظم-اللاب» من جوه المجلد اللي طلع.
)
echo كود خروج المثبّت: %RC% >> "%LOG%"
echo.
if "%RC%"=="0" (
    echo خلص التثبيت. التفاصيل في ملف install-log.txt على سطح المكتب.
) else (
    echo حصلت مشكلة في التثبيت. التفاصيل في ملف install-log.txt على سطح المكتب.
    echo ابعت صورة الشاشة دي وملف السجل لميزو.
)
echo.
echo دوس أي زرار عشان تقفل النافذة دي.
pause >nul
