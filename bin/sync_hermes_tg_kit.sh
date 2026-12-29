#!/usr/bin/env bash
# sync_hermes_tg_kit.sh — Pull latest maximusmaximus/hermes-tg-kit into vendor/hermes_tg_kit/.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KIT_SRC="${HERMES_TG_KIT_DIR:-}"
TMP_CLONE=""

cleanup() {
  if [ -n "$TMP_CLONE" ] && [ -d "$TMP_CLONE" ]; then
    rm -rf "$TMP_CLONE"
  fi
}
trap cleanup EXIT

if [ -z "$KIT_SRC" ]; then
  TMP_CLONE="$(mktemp -d)"
  git clone --depth 1 https://github.com/maximusmaximus/hermes-tg-kit.git "$TMP_CLONE"
  KIT_SRC="$TMP_CLONE"
fi

PY_BIN="${POA_PYTHON:-python3}"
if [ -x "$HOME/.hermes/hermes-agent/venv/bin/python" ]; then
  PY_BIN="$HOME/.hermes/hermes-agent/venv/bin/python"
fi

"$PY_BIN" "$KIT_SRC/scripts/sync_into_agent.py" "$REPO_DIR"
