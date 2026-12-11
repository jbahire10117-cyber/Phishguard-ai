@echo off
title PhishGuard AI - Cybersecurity Assistant Web Chat
cd /d "%~dp0"
echo Starting PhishGuard AI Cybersecurity Assistant...
start http://127.0.0.1:5000
python chatbot_server.py
if errorlevel 1 (
    echo.
    echo Server exited with an error.
    pause
)
