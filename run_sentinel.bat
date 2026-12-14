@echo off
title PC Sentinel - Blue Team Audit
cd /d "%~dp0"
python sentinel_audit.py %*
echo.
pause
