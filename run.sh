#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
# Bind to loopback by default. Put Nginx/Caddy with HTTPS in front.
HOST="${MULTITUNNEL_HOST:-127.0.0.1}"
PORT="${MULTITUNNEL_PORT:-8000}"
exec uvicorn main:app --host "$HOST" --port "$PORT"
