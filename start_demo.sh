#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# Stop any old WebShield instances if already running on 5001 or 8000-8002
for port in 5001 8000 8001 8002; do
  pids=$(lsof -tiTCP:"$port" -sTCP:LISTEN || true)
  if [ -n "$pids" ]; then
    kill $pids 2>/dev/null || true
    sleep 1
  fi
done

echo "Starting 3 Demo Targets (http://127.0.0.1:8000, :8001, :8002) ..."
.venv/bin/python scripts/demo_target.py --all >/tmp/webshield_demo_target.log 2>&1 &
TARGET_PID=$!

cleanup() {
  echo ""
  echo "Stopping servers..."
  kill "$TARGET_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 1
echo "Starting WebShield AI website on http://127.0.0.1:5001 ..."
echo ">>> Open this in Safari/Chrome: http://127.0.0.1:5001 <<<"
echo "(Press Ctrl+C to stop both servers)"
PORT=5001 .venv/bin/python run.py
