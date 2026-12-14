#!/usr/bin/env bash
# Modo desarrollo: API con recarga en :8700 y Vite en :5173 (proxy /api → 8700).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
backend/.venv/bin/uvicorn nexus.main:create_app --factory --host 127.0.0.1 --port 8700 --reload --app-dir backend &
API=$!
trap 'kill $API 2>/dev/null' EXIT
cd frontend && npm run dev
