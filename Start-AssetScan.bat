@echo off
REM ---------------------------------------------------------------------------
REM AssetScan-Pro - Convenience launcher for the local interactive scan.
REM Forwards any extra arguments to AssetScan.ps1, e.g.:
REM     Start-AssetScan.bat -DryRun
REM     Start-AssetScan.bat -InputFile examples\computers.txt
REM ---------------------------------------------------------------------------
setlocal
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0AssetScan.ps1" %*
echo.
pause
endlocal
