#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -f .env ]; then
  cp .env.example .env
  echo "[Sentra AI Mobile] Created .env from .env.example (edit .env to add GOOGLE_API_KEY / TELEGRAM_BOT_TOKEN if desired)."
fi

if [ "${1:-}" = "--local" ]; then
  echo "[Sentra AI Mobile] Starting backend in local Python mode (without Docker)..."
  python3 -m venv .venv
  source .venv/bin/activate
  pip install -q -r backend/requirements.txt

  set -a
  source .env
  set +a

  (cd backend && uvicorn main:app --host 0.0.0.0 --port "${BACKEND_PORT:-8000}") &
  BACK_PID=$!

  trap 'kill $BACK_PID 2>/dev/null || true' EXIT INT TERM
  echo ""
  echo "Sentra AI Mobile Backend is running:"
  echo "  Backend API / Docs: http://localhost:${BACKEND_PORT:-8000}/docs"
  echo "  Health Check:       http://localhost:${BACKEND_PORT:-8000}/health"
  echo "  Danger Zones Map:   http://localhost:${BACKEND_PORT:-8000}/map/"
  wait
else
  echo "[Sentra AI Mobile] Starting Mobile Backend via Docker Compose..."
  docker compose up --build -d
  echo ""
  echo "Sentra AI Mobile Backend is running:"
  echo "  Backend API / Docs: http://localhost:${BACKEND_PORT:-8000}/docs"
  echo "  Health Check:       http://localhost:${BACKEND_PORT:-8000}/health"
  echo "  Danger Zones Map:   http://localhost:${BACKEND_PORT:-8000}/map/"
  echo ""
  echo "Optional Family Shield Telegram Bot: docker compose --profile bot up --build -d"
  echo "View logs: docker compose logs -f"
  echo "Stop all:  docker compose down"
fi
