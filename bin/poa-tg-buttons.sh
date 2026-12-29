#!/usr/bin/env bash
# poa-tg-buttons.sh — Quick wrapper for Telegram Kitchen Sink & contextual button presets.
# Usage:
#   poa-tg-buttons.sh kitchen-sink
#   poa-tg-buttons.sh confirm-spend --text "..."
#   poa-tg-buttons.sh confirm-large-spend --text "..."
#   poa-tg-buttons.sh escrow-detect-ready --text "..."
#   poa-tg-buttons.sh confirm-key --text "..."
#   poa-tg-buttons.sh confirm-plan --text "..."
#   poa-tg-buttons.sh keys|domains|auctions|network|post|retry|clear
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${POA_PYTHON:-python3}"
if [ -x "$HOME/.hermes/hermes-agent/venv/bin/python" ]; then
  PY="$HOME/.hermes/hermes-agent/venv/bin/python"
fi

PRESET="${1:-kitchen-sink}"
shift || true

exec "$PY" "$SCRIPT_DIR/poa_notify.py" buttons "$PRESET" "$@"
