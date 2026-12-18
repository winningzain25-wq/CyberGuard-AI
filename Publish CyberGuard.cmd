
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0submission\Publish-CyberGuard.ps1"
if errorlevel 1 echo CyberGuard publish did not complete. Review the message above.
pause
