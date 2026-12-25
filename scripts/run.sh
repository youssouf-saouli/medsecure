#!/usr/bin/env bash
# MedSecure - one-command launcher for macOS / Linux
set -e
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "Python 3.10+ is required"; exit 1; }
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt
[ -f .env ] || cp .env.example .env
echo "MedSecure is starting: open http://127.0.0.1:5000 (Ctrl+C to stop)"
python medsecure/app.py
