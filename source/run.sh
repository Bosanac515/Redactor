#!/bin/sh
set -e
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
VENV="${XDG_DATA_HOME:-$HOME/.local/share}/redactor/venv"
if [ ! -f "$VENV/ok4" ]; then
  python3 -m venv "$VENV"
  "$VENV/bin/python" -m pip install -r requirements.txt
  touch "$VENV/ok4"
fi
exec "$VENV/bin/python" app.py
