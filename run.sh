#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [ -x ".venv/bin/python" ]; then
    exec .venv/bin/python -m app.main "$@"
else
    echo "[IGDS] Virtual environment not found. Run: bash scripts/setup_linux.sh"
    exit 1
fi
