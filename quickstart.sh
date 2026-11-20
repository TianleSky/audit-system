#!/usr/bin/env bash
set -e

echo "============================================"
echo "  Audit System - Quick Start (Linux/Mac)"
echo "============================================"
echo

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

# 1. Check Python
echo "[1/5] Checking Python..."
if command -v python3 &>/dev/null; then
    PY=python3
elif command -v python &>/dev/null; then
    PY=python
else
    echo "ERROR: Python not found. Please install Python 3.11+."
    exit 1
fi
PYVER=$($PY --version 2>&1 | awk '{print $2}')
echo "  Python $PYVER found."
echo

# 2. Create venv
echo "[2/5] Setting up virtual environment..."
if [ ! -d ".venv" ]; then
    $PY -m venv .venv
    echo "  Virtual environment created."
else
    echo "  Virtual environment already exists."
fi
source .venv/bin/activate
echo

# 3. Install dependencies
echo "[3/5] Installing dependencies..."
python -m pip install --upgrade pip -q
pip install -e ".[dev]" -q 2>/dev/null || {
    echo "  Retrying with core dependencies..."
    pip install fastapi "uvicorn[standard]" asyncpg "sqlalchemy[asyncio]" pydantic pydantic-settings openai anthropic langgraph httpx rich pyyaml python-dotenv gitpython jinja2 "psycopg[binary,pool]" mcp fastmcp pytest pytest-asyncio -q
}
echo "  Dependencies installed."
echo

# 4. Create .env
echo "[4/5] Checking configuration..."
if [ ! -f ".env" ]; then
    cp ".env.example" ".env"
    echo "  .env created from .env.example"
    echo "  IMPORTANT: Edit .env to set your LLM API key and database URL."
else
    echo "  .env already exists."
fi
echo

# 5. Start server
echo "[5/5] Starting server..."
echo
echo "  Web-only mode: no PostgreSQL needed, can browse UI and config."
echo "  Full mode:     needs PostgreSQL, can run audits."
echo
read -p "Start in (1) Web-only mode or (2) Full mode? [1]: " MODE
if [ "$MODE" = "2" ]; then
    echo "  Starting FULL mode (web + worker)..."
    export PYTHONPATH="$ROOT:$ROOT/_site"
    python start.py --port 8090
else
    echo "  Starting WEB-ONLY mode..."
    export PYTHONPATH="$ROOT:$ROOT/_site"
    python start.py --web-only --port 8090
fi
