@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

echo ============================================
echo   Audit System - Quick Start (Windows)
echo ============================================
echo.

:: Get script directory
set "ROOT=%~dp0"
set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"

:: 1. Check Python
echo [1/5] Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python not found. Please install Python 3.11+ from https://python.org
    pause
    exit /b 1
)
for /f "tokens=2" %%i in ('python --version 2^>^&1') do set "PYVER=%%i"
echo   Python %PYVER% found.
echo.

:: 2. Create venv
echo [2/5] Setting up virtual environment...
if not exist ".venv" (
    python -m venv .venv
    echo   Virtual environment created.
) else (
    echo   Virtual environment already exists.
)
call ".venv\Scripts\activate.bat"
echo.

:: 3. Install dependencies
echo [3/5] Installing dependencies...
python -m pip install --upgrade pip -q
pip install -e ".[dev]" -q 2>nul
if errorlevel 1 (
    echo   Retrying with requirements...
    pip install fastapi uvicorn[standard] asyncpg sqlalchemy[asyncio] pydantic pydantic-settings openai anthropic langgraph httpx rich pyyaml python-dotenv gitpython jinja2 psycopg[binary,pool] mcp fastmcp pytest pytest-asyncio -q
)
echo   Dependencies installed.
echo.

:: 4. Create .env
echo [4/5] Checking configuration...
if not exist ".env" (
    copy ".env.example" ".env" >nul
    echo   .env created from .env.example
    echo   IMPORTANT: Edit .env to set your LLM API key and database URL.
) else (
    echo   .env already exists.
)
echo.

:: 5. Start server
echo [5/5] Starting server...
echo.
echo   Web-only mode: no PostgreSQL needed, can browse UI and config.
echo   Full mode:     needs PostgreSQL, can run audits.
echo.
set /p "MODE=Start in (1) Web-only mode or (2) Full mode? [1]: "
if "%MODE%"=="2" (
    echo   Starting FULL mode (web + worker)...
    set "PYTHONPATH=%ROOT%;%ROOT%\_site"
    python start.py --port 8090
) else (
    echo   Starting WEB-ONLY mode...
    set "PYTHONPATH=%ROOT%;%ROOT%\_site"
    python start.py --web-only --port 8090
)

pause
