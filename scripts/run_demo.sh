#!/usr/bin/env bash
# Brings up the credsys demo: runs the full issue->anchor->verify->disclose->
# revoke->re-verify seed flow, then starts the API (with its 4 UI pages) for
# interactive exploration.
#
# HONESTY NOTE (see docs/LIMITATIONS.md): the "3 validators" in this project
# are simulated in-process (ledger/network.py), exercised by the test suite
# and by scripts/demo_seed.py's single in-process Chain -- this script does
# NOT start three separate validator server processes on three ports. It
# starts one API process (which is where the UI and the maker-checker
# certificate flow live) and runs the seed script against an in-process
# chain to print a full demo trace to the terminal.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ ! -d .venv ]; then
  echo "No .venv found -- run: python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'"
  exit 1
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "=============================================="
echo " credsys demo"
echo "=============================================="

echo
echo "--- Seeding and running the full demo flow (scratch crypto) ---"
python3 scripts/demo_seed.py

echo
echo "--- Starting the API (library crypto, port 8000) ---"
echo "Visit http://127.0.0.1:8000/ui/verifier (and /issuer, /holder, /admin)."
echo "Press Ctrl+C to stop."
echo
exec python3 -m credsys.cli serve --port 8000
