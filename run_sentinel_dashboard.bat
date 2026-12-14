@echo off
title PC Sentinel - Scan + Dashboard
cd /d "%~dp0"
python sentinel_audit.py --open %*
echo.
pause
