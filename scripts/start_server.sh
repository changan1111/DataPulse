#!/usr/bin/env bash
cd "$(dirname "$0")/.."
PY="$(command -v python3 || command -v python)" || { echo "Python 3 is required (install it from python.org)."; exit 1; }
if [ ! -f .env ]; then
  "$PY" scripts/first_run.py || exit 1      # creates .env and the two secrets
  echo
  echo "Now open .env and fill in your Blaze and NAS details (see docs/STORIGEN_TEST.md), then run this script again."
  exit 0
fi
"$PY" scripts/first_run.py || exit 1        # fills the two secrets only if they are still placeholders (silent otherwise)
[ -d .venv ] || { "$PY" -m venv .venv && .venv/bin/pip install -r requirements.txt; }
exec .venv/bin/python server/run.py
