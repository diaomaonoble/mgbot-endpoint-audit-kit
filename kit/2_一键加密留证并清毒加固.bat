@echo off
setlocal
cd /d "%TEMP%"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "KIT_SCRIPT=%~dp0scripts\step2_clean_harden.ps1"
%SystemRoot%\System32\net.exe session >nul 2>&1
if %errorLevel% neq 0 (
  "%PS%" -NoProfile -Command "$s=$env:KIT_SCRIPT; Start-Process -FilePath $env:PS -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -NoExit -File \"' + $s + '\"')"
  exit /b
)
"%PS%" -NoProfile -ExecutionPolicy Bypass -NoExit -File "%KIT_SCRIPT%"
