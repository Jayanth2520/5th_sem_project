@echo off
title SENTINEL - Automated Test Suite
echo ======================================================================
echo   SENTINEL: Running Automated Test Suite
echo ======================================================================
echo.

where python >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    set PY_CMD=python
) else (
    if exist "C:\Users\Admin\Python311\python.exe" (
        set PY_CMD="C:\Users\Admin\Python311\python.exe"
    ) else (
        echo [ERROR] Python not found.
        pause
        exit /b 1
    )
)

%PY_CMD% tests.py
echo.
pause
