@echo off
title PhishGuard AI - Fake URL Detector
cd /d "%~dp0"
echo Starting PhishGuard AI Desktop Sentinel...
python main.py
if errorlevel 1 (
    echo.
    echo Application exited with an error.
    pause
)
