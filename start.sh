#!/usr/bin/env sh
# Sable launcher for Linux / macOS / Flux OS
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then
  exec python3 app.py "$@"
else
  echo "Python 3.10 or newer is required. Install it with your package manager."
  exit 1
fi
