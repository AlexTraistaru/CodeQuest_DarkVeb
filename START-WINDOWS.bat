@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-wrapper.ps1"
if errorlevel 1 (echo Setup failed. See README.md & pause & exit /b 1)
echo Ready. Open this folder in Android Studio.
pause
