#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[IGDS] Setting up Python virtual environment in $ROOT/.venv ..."
if [ ! -x "$ROOT/.venv/bin/python" ]; then
    python3 -m venv "$ROOT/.venv"
fi

"$ROOT/.venv/bin/python" -m pip install --upgrade pip
"$ROOT/.venv/bin/python" -m pip install -r "$ROOT/requirements.txt"

chmod +x "$ROOT/run.sh" "$ROOT/scripts/setup_linux.sh"

echo "[IGDS] Setup complete."
echo "[IGDS] Launch GUI: ./run.sh"
echo "[IGDS] Check env : ./.venv/bin/python -m app.cli env"
echo "[IGDS] Check tools: ./.venv/bin/python -m app.cli tools"
