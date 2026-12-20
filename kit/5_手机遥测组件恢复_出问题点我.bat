@echo off
setlocal
cd /d "%TEMP%"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "KIT_SCRIPT=%~dp0scripts\step5_phone_restore.ps1"
"%PS%" -NoProfile -ExecutionPolicy Bypass -NoExit -File "%KIT_SCRIPT%"
