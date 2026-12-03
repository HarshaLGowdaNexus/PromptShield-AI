@echo off
setlocal enabledelayedexpansion

echo ===========================================================================
echo       PROMPTSHIELD AI ? AUTOMATED 1-CLICK LAUNCHER (WINDOWS)
echo ===========================================================================
echo [INFO] Working directory: %~dp0
cd /d "%~dp0"

:: 1. Check Python installation
where python >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Python is not installed or not in PATH. Please install Python 3.10+.
    pause
    exit /b 1
)

:: 2. Check Node.js installation
where node >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Node.js is not installed or not in PATH. Please install Node.js 18+.
    pause
    exit /b 1
)

:: 3. Setup Virtual Environment
if not exist "venv\Scripts\activate.bat" (
    echo [INFO] Creating Python virtual environment in .\venv ...
    python -m venv venv
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
)

echo [INFO] Activating virtual environment...
call venv\Scripts\activate.bat

:: 4. Ensure Dependencies are installed
if not exist "venv\.deps_installed" (
    echo [INFO] Installing Python dependencies from requirements.txt...
    pip install -r requirements.txt
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Failed to install Python dependencies.
        pause
        exit /b 1
    )
    echo deps_installed > venv\.deps_installed
)

if not exist "node_modules" (
    echo [INFO] Installing Node.js dependencies from package.json...
    npm install
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Failed to install Node.js dependencies.
        pause
        exit /b 1
    )
)

:: 5. Ensure .env exists
if not exist ".env" (
    echo [INFO] Creating .env from .env.example ...
    copy .env.example .env >nul
)

:: 6. Run Quality Gates Verification
echo [INFO] Running Quality Gates Pre-Flight Check...
python scripts\run_quality_gates.py
if %ERRORLEVEL% neq 0 (
    echo [WARNING] Quality gates check flagged potential warnings. Continuing to boot server...
)

:: 7. Launch Browser in background
echo [INFO] Opening PromptShield Dashboard in default browser...
start "" "http://127.0.0.1:8000"

:: 8. Start FastAPI Server
echo ===========================================================================
echo [READY] PromptShield AI server starting on http://127.0.0.1:8000
echo         Press CTRL+C in this terminal to stop the server.
echo ===========================================================================
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

pause
