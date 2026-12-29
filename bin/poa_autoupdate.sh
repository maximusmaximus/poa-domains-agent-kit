#!/usr/bin/env bash
# poa_autoupdate.sh — Rollback-safe auto-updater for `poa-domains-agent` on Raspberry Pi.
#
# Pulls latest `origin/main` from `maximusmaximus/poa-domains-agent-kit` (rebasing clean local
# self-update commits if present), runs full unit tests + `secret_scan.py` (auto-rolling back
# on any failure), syncs SOUL.md / skills / systemd units, preserves live settings, and runs a
# safe restart ONLY when config/systemd requires one (deferring automatically if a batch is running).

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE_NAME="${POA_PROFILE_NAME:-poa-domains}"
STATE_DIR="${POA_DOMAINS_HOME:-$HOME/.poa-domains}"
LOCK_FILE="$STATE_DIR/.autoupdate.lock"
LOG_FILE="$STATE_DIR/autoupdate.log"
PY_BIN="$HOME/.hermes/hermes-agent/venv/bin/python"
if [ ! -x "$PY_BIN" ]; then
  PY_BIN="$(command -v python3)"
fi

FORCE_SYNC=0
NO_RESTART=0
NO_NOTIFY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force-sync) FORCE_SYNC=1; shift ;;
    --no-restart) NO_RESTART=1; shift ;;
    --no-notify) NO_NOTIFY=1; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

log() {
  printf '%s [poa-autoupdate] %s\n' "$(date -Is)" "$*" | tee -a "$LOG_FILE" >&2
}

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  exit 0
fi

cd "$REPO_DIR"
if [ ! -d "$REPO_DIR/.git" ]; then
  log "No .git repository at $REPO_DIR; skipping pull."
  exit 0
fi

PREV_SHA="$(git rev-parse HEAD)"
if ! git fetch origin main --quiet; then
  log "git fetch origin main failed (offline or network error); skipping."
  exit 0
fi

REMOTE_SHA="$(git rev-parse origin/main)"
LOCAL_ONLY="$(git rev-list --count origin/main..HEAD)"
REMOTE_ONLY="$(git rev-list --count HEAD..origin/main)"

if [ "$REMOTE_ONLY" -eq 0 ] && [ "$FORCE_SYNC" -eq 0 ]; then
  exit 0
fi

PULLED=0
if [ "$REMOTE_ONLY" -gt 0 ]; then
  # Refuse pull only if tracked files have uncommitted edits (untracked files like bin/poa_bidwatch.py are fine)
  if ! git diff --quiet || ! git diff --cached --quiet; then
    log "Tracked files have uncommitted local changes; skipping pull to avoid overwriting."
    exit 0
  fi

  if [ "$LOCAL_ONLY" -eq 0 ]; then
    log "Fast-forwarding ${PREV_SHA:0:7} -> ${REMOTE_SHA:0:7}..."
    git merge --ff-only origin/main --quiet
    PULLED=1
  else
    log "Rebasing $LOCAL_ONLY local self-update commit(s) onto origin/main (${REMOTE_SHA:0:7})..."
    if git rebase origin/main --quiet; then
      PULLED=1
    else
      log "Rebase conflict detected; aborting rebase cleanly and keeping local state."
      git rebase --abort >/dev/null 2>&1 || true
      exit 0
    fi
  fi
fi

NEW_SHA="$(git rev-parse HEAD)"
chmod +x "$REPO_DIR"/bin/*.sh "$REPO_DIR"/bin/*.py 2>/dev/null || true

# Fail-closed validation gate (auto-rollback on any test or secret-scan failure!)
if ! "$PY_BIN" -m unittest discover -s "$REPO_DIR/tests" -q || ! "$PY_BIN" "$REPO_DIR/tests/secret_scan.py" "$REPO_DIR" >/dev/null; then
  log "Validation gate FAILED after update ($NEW_SHA); rolling back to $PREV_SHA!"
  if [ "$PULLED" -eq 1 ]; then
    git reset --hard "$PREV_SHA" --quiet
    chmod +x "$REPO_DIR"/bin/*.sh "$REPO_DIR"/bin/*.py 2>/dev/null || true
  fi
  if [ "$NO_NOTIFY" -eq 0 ]; then
    "$PY_BIN" "$REPO_DIR/bin/poa_notify.py" banner --section sync \
      --detail "Skipped broken update — stayed on previous version" >/dev/null 2>&1 || true
  fi
  exit 2
fi

CHANGED_FILES=""
if [ "$PREV_SHA" != "$NEW_SHA" ]; then
  CHANGED_FILES="$(git diff --name-only "$PREV_SHA" "$NEW_SHA" || true)"
fi

# Always sync SOUL.md & skills (zero downtime; reloads automatically on next turn)
bash "$REPO_DIR/bin/poa_agent_setup.sh" --update-soul --profile "$PROFILE_NAME" >/dev/null

# Sync systemd units & timers if systemd/ changed or --force-sync
if [ "$FORCE_SYNC" -eq 1 ] || printf '%s\n' "$CHANGED_FILES" | grep -q '^systemd/'; then
  log "Syncing systemd user units & timers..."
  mkdir -p "$HOME/.config/systemd/user"
  for u in \
    poa-domains-watchdog.service poa-domains-watchdog.timer \
    poa-tx-watch.service poa-tx-watch.timer \
    poa-domains-tracker-sync.service poa-domains-tracker-sync.timer \
    poa-domains-autoupdate.service poa-domains-autoupdate.timer \
    poa-domains-upstream-sync.service poa-domains-upstream-sync.timer \
    poa-domains-boot-notify.service; do
    if [ -f "$REPO_DIR/systemd/$u" ]; then
      cp "$REPO_DIR/systemd/$u" "$HOME/.config/systemd/user/$u"
    fi
  done
  systemctl --user daemon-reload
  systemctl --user enable --now poa-domains-watchdog.timer >/dev/null 2>&1 || true
  systemctl --user enable --now poa-tx-watch.timer >/dev/null 2>&1 || true
  systemctl --user enable --now poa-domains-tracker-sync.timer >/dev/null 2>&1 || true
  systemctl --user enable --now poa-domains-autoupdate.timer >/dev/null 2>&1 || true
  systemctl --user enable --now poa-domains-upstream-sync.timer >/dev/null 2>&1 || true
  systemctl --user enable poa-domains-boot-notify.service >/dev/null 2>&1 || true
fi

# Restart gateway safely if config.template.yaml or hermes_plugin/ changed (preserving live settings & deferring if busy!)
NEED_CONFIG_RENDER=0
NEED_PLUGIN_RELOAD=0
if printf '%s\n' "$CHANGED_FILES" | grep -q '^config/config\.template\.yaml$'; then
  NEED_CONFIG_RENDER=1
fi
if printf '%s\n' "$CHANGED_FILES" | grep -q '^hermes_plugin/'; then
  NEED_PLUGIN_RELOAD=1
fi

if [ "$NEED_CONFIG_RENDER" -eq 1 ] && [ "$NO_RESTART" -eq 0 ]; then
  log "Config template changed; running settings-preserving safe restart..."
  bash "$REPO_DIR/bin/poa_restart_safe.sh" --render-config --no-notify --reason "autoupdate:${NEW_SHA:0:7}" >/dev/null
elif [ "$NEED_PLUGIN_RELOAD" -eq 1 ] && [ "$NO_RESTART" -eq 0 ]; then
  log "Inline plugin changed; running safe gateway restart to reload handlers..."
  bash "$REPO_DIR/bin/poa_restart_safe.sh" --no-notify --reason "plugin:${NEW_SHA:0:7}" >/dev/null
elif [ "$FORCE_SYNC" -eq 1 ] && [ ! -f "$HOME/.hermes/profiles/$PROFILE_NAME/config.yaml" ] && [ "$NO_RESTART" -eq 0 ]; then
  bash "$REPO_DIR/bin/poa_restart_safe.sh" --render-config --no-notify --reason "force_sync" >/dev/null
fi

# Read-only post-update smoke checks
"$PY_BIN" "$REPO_DIR/bin/poa_keys.py" list >/dev/null
"$PY_BIN" "$REPO_DIR/bin/poa_jobs.py" status >/dev/null
"$PY_BIN" "$REPO_DIR/bin/poa_domains_cli.py" status >/dev/null

if [ "$PULLED" -eq 1 ]; then
  SUBJECT="$(git log -1 --pretty=%s)"
  log "Updated cleanly to ${NEW_SHA:0:7}: $SUBJECT"
  if [ "$NO_NOTIFY" -eq 0 ]; then
    "$PY_BIN" "$REPO_DIR/bin/poa_notify.py" banner --section sync \
      --detail "Agent tools up to date (${NEW_SHA:0:7})" >/dev/null 2>&1 || true
  fi
else
  log "Sync verified at ${NEW_SHA:0:7}."
  if [ "$FORCE_SYNC" -eq 1 ] && [ "$NO_NOTIFY" -eq 0 ]; then
    "$PY_BIN" "$REPO_DIR/bin/poa_notify.py" banner --section sync \
      --detail "Agent tools up to date (${NEW_SHA:0:7})" >/dev/null 2>&1 || true
  fi
fi
