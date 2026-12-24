#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ ! -d ".venv" ]; then
  echo "[SentinelOS] Creating Python virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "[SentinelOS] Created .env from .env.example (please review secret keys before production use)."
fi

if [ ! -d "frontend/dist" ]; then
  echo "[SentinelOS] Building React frontend..."
  (cd frontend && npm install && npm run build)
fi

python -m backend.database.init_db
echo "[SentinelOS] Starting SentinelOS on http://0.0.0.0:${SENTINEL_PORT:-5000}"
exec python -m backend.app
