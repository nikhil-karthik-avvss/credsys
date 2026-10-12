#!/usr/bin/env bash
# Brings up the credsys demo: runs the full issue->anchor->verify->disclose->
# revoke->re-verify seed flow, then starts the API (with its 4 UI pages) for
# interactive exploration.
#
# The server is started in demo mode: it bootstraps 3 admins, onboards issuer
# ORG-0001 through a real 2-of-3 council vote, creates issuer staff and two
# holders, and issues one credential -- then serves the full UI at /ui/.
#
# HONESTY NOTE (see docs/LIMITATIONS.md): the 3 validators, the signer service
# and the witness are separate components with their own keys, but they run
# inside the one API process -- not as separate servers on separate ports.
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
echo "--- Starting the system in demo mode (library crypto, port ${PORT:-8000}) ---"
echo "Visit http://127.0.0.1:${PORT:-8000}/ui/ -- press Ctrl+C to stop."
echo
exec python3 -m credsys.cli serve --port "${PORT:-8000}" --demo
