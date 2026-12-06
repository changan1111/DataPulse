#!/usr/bin/env bash
cd "$(dirname "$0")/.."
[ -f .env ] || { cp .env.example .env; echo "Created .env - edit it (addresses, keys, passwords), then run this script again."; exit 0; }
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -r requirements.txt; }
exec .venv/bin/python server/run.py
