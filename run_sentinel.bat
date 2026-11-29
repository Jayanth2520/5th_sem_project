@echo off
title SENTINEL - Security Operations Simulator
echo ======================================================================
echo   SENTINEL: Multi-Agent Corporate Espionage & Security Simulator
echo ======================================================================
echo.

setlocal enabledelayedexpansion

set PY_CMD=""
if exist "C:\Users\Admin\.gemini\antigravity\scratch\Python311\python.exe" (
    set PY_CMD="C:\Users\Admin\.gemini\antigravity\scratch\Python311\python.exe"
) else if exist "C:\Users\Admin\Python311\python.exe" (
    set PY_CMD="C:\Users\Admin\Python311\python.exe"
) else (
    where python >nul 2>&1
    if %ERRORLEVEL% EQU 0 (
        set PY_CMD=python
    )
)

if %PY_CMD%=="" (
    echo [ERROR] Python 3.11+ not found.
    pause
    exit /b 1
)

cd /d "%~dp0"

echo [*] Using Python: %PY_CMD%
echo [*] Launching Streamlit Dashboard via Python module runner...
echo [*] Access at: http://localhost:8501
echo.

%PY_CMD% -m streamlit run app.py

pause
