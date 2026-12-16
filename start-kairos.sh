#!/usr/bin/env bash
# Launch Kairos Triage Lab on local loopback (127.0.0.1:8787) for Kali Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

HOST="127.0.0.1"
PORT="${KAIROS_PORT:-8787}"

if [[ -x ".venv/bin/python" ]]; then
  PYTHON_BIN=".venv/bin/python"
else
  PYTHON_BIN="python3"
fi

echo "[Kairos Triage Lab] Starting offline-first loopback server on http://${HOST}:${PORT}"
exec "$PYTHON_BIN" run.py --host "$HOST" --port "$PORT"
