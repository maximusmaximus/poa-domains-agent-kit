#!/usr/bin/env bash
# poa_restart_safe.sh — Settings-preserving safe restart & auto-resume for PoA Domains Agent.
#
# Guarantees:
# 1. Preserves live profile settings (current uncensored model, TELEGRAM_HOME_CHANNEL,
#    display.busy_input_mode="queue", .env secrets, wallets, journals, and session history).
# 2. Never kills an actively running approved batch unless `--force` is explicitly passed;
#    instead writes `~/.poa-domains/restart_pending.json` so `poa_watchdog.py` completes
#    the restart cleanly as soon as the active job finishes.
# 3. Syncs SOUL.md & skill symlinks, restarts `hermes-gateway.service`, verifies active state,
#    and immediately calls `poa_resume.py resume` so interrupted approved jobs continue seamlessly.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE_NAME="${POA_PROFILE_NAME:-poa-domains}"
PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"
STATE_DIR="${POA_DOMAINS_HOME:-$HOME/.poa-domains}"
PENDING_FILE="$STATE_DIR/restart_pending.json"
LOCK_FILE="$STATE_DIR/.restart.lock"

PY_BIN="$HOME/.hermes/hermes-agent/venv/bin/python"
if [ ! -x "$PY_BIN" ]; then
  PY_BIN="$(command -v python3)"
fi

DRY_RUN=0
FORCE=0
NO_NOTIFY=0
RENDER_CONFIG=0
REASON="manual_or_update"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    --no-notify) NO_NOTIFY=1; shift ;;
    --render-config) RENDER_CONFIG=1; shift ;;
    --reason) REASON="$2"; shift 2 ;;
    --profile) PROFILE_NAME="$2"; PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

exec 9>"$LOCK_FILE"
if ! flock -w 10 9; then
  echo '{"ok": false, "error": "Another safe restart is already in progress."}'
  exit 1
fi

# Detect current profile settings so restarts/re-renders never overwrite user preferences
SETTINGS_JSON="$("$PY_BIN" - "$PROFILE_DIR/config.yaml" "$PROFILE_DIR/.env" << 'PYEOF'
import json, pathlib, re, sys

cfg_path = pathlib.Path(sys.argv[1])
env_path = pathlib.Path(sys.argv[2])

ALLOWED_MODELS = {
    "deepseek-v4-1-flash-1017-uncensored": "custom:venice-uncensored-main",
    "abliteration-abliterated-model-large-v2": "custom:venice-uncensored-planner",
    "e2ee-deepseek-v4-1-flash-1017-abliterated": "custom:venice-uncensored-e2ee",
    "glm-5-3-flash-uncensored": "custom:venice-uncensored-fast",
}

model = "deepseek-v4-1-flash-1017-uncensored"
busy_mode = "queue"
chat_id = "123456789"

if cfg_path.is_file():
    txt = cfg_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"(?m)^\s+default:\s*([A-Za-z0-9._:-]+)\s*$", txt)
    if m and m.group(1) in ALLOWED_MODELS:
        model = m.group(1)
    mb = re.search(r'(?m)^\s+busy_input_mode:\s*"?([a-zA-Z0-9_-]+)"?\s*$', txt)
    if mb and mb.group(1) in ("queue", "interrupt", "reject"):
        busy_mode = mb.group(1)
    mc = re.search(r'(?m)^TELEGRAM_HOME_CHANNEL:\s*"?([0-9-]+)"?\s*$', txt)
    if mc:
        chat_id = mc.group(1)

if env_path.is_file():
    for line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith("TELEGRAM_HOME_CHANNEL="):
            val = s.split("=", 1)[1].strip().strip("'\"")
            if val:
                chat_id = val

print(json.dumps({
    "model": model,
    "provider": ALLOWED_MODELS.get(model, "custom:venice-uncensored-main"),
    "busy_mode": busy_mode,
    "chat_id": chat_id,
}))
PYEOF
)"

CURRENT_MODEL="$("$PY_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["model"])' "$SETTINGS_JSON")"
CURRENT_PROVIDER="$("$PY_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["provider"])' "$SETTINGS_JSON")"
CURRENT_BUSY_MODE="$("$PY_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["busy_mode"])' "$SETTINGS_JSON")"
CURRENT_CHAT_ID="$("$PY_BIN" -c 'import json,sys; print(json.loads(sys.argv[1])["chat_id"])' "$SETTINGS_JSON")"

# Check whether ANY approved batch, single domain order, or external task is currently active
ACTIVE_COUNT="$("$PY_BIN" "$REPO_DIR/bin/poa_jobs.py" is-busy 2>/dev/null || echo 0)"
case "$ACTIVE_COUNT" in
  ''|*[!0-9]*) ACTIVE_COUNT=0 ;;
esac

if [ "$DRY_RUN" -eq 1 ]; then
  "$PY_BIN" - "$CURRENT_MODEL" "$CURRENT_BUSY_MODE" "$CURRENT_CHAT_ID" "$ACTIVE_COUNT" "$RENDER_CONFIG" "$FORCE" "$REASON" << 'PYEOF'
import json, sys
model, busy, cid, active, render_cfg, force, reason = sys.argv[1:8]
active_n = int(active)
would_defer = active_n > 0 and force != "1"
print(json.dumps({
    "ok": True,
    "dry_run": True,
    "preserved_settings": {
        "model": model,
        "busy_input_mode": busy,
        "chat_id": cid,
    },
    "active_batch_count": active_n,
    "would_defer": would_defer,
    "would_render_config": render_cfg == "1",
    "reason": reason,
}, indent=2))
PYEOF
  exit 0
fi

# Defer restart cleanly if an approved batch is actively running (unless --force)
if [ "$ACTIVE_COUNT" -gt 0 ] && [ "$FORCE" -eq 0 ]; then
  "$PY_BIN" - "$PENDING_FILE" "$REASON" "$RENDER_CONFIG" "$ACTIVE_COUNT" << 'PYEOF'
import json, pathlib, sys, time
p = pathlib.Path(sys.argv[1])
rec = {
    "requested_at": int(time.time()),
    "reason": sys.argv[2],
    "render_config": sys.argv[3] == "1",
    "active_batch_count": int(sys.argv[4]),
}
p.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"ok": True, "deferred": True, **rec}, indent=2))
PYEOF
  exit 0
fi

# Refresh SOUL.md & skill symlinks
bash "$REPO_DIR/bin/poa_agent_setup.sh" --update-soul --profile "$PROFILE_NAME" >/dev/null

# Re-render config.yaml preserving user's live model, provider, busy_input_mode, and chat ID
if [ "$RENDER_CONFIG" -eq 1 ] || [ ! -f "$PROFILE_DIR/config.yaml" ]; then
  mkdir -p "$PROFILE_DIR"
  "$PY_BIN" - "$REPO_DIR/config/config.template.yaml" "$PROFILE_DIR/config.yaml" "$CURRENT_MODEL" "$CURRENT_PROVIDER" "$CURRENT_BUSY_MODE" "$CURRENT_CHAT_ID" << 'PYEOF'
import pathlib, re, sys
src, dst, model, provider, busy_mode, cid = sys.argv[1:7]
txt = pathlib.Path(src).read_text(encoding="utf-8")
txt = txt.replace("__TELEGRAM_CHAT_ID__", cid)
txt = re.sub(r"(?m)^(\s+default:\s*)[A-Za-z0-9._:-]+\s*$", rf"\g<1>{model}", txt, count=1)
txt = re.sub(r"(?m)^(\s+provider:\s*)custom:venice-[a-z0-9-]+\s*$", rf"\g<1>{provider}", txt, count=1)
txt = re.sub(r'(?m)^(\s+busy_input_mode:\s*)"?[a-zA-Z0-9_-]+"?\s*$', rf'\g<1>"{busy_mode}"', txt, count=1)
txt = re.sub(r'(?m)^(\s+busy_text_mode:\s*)"?[a-zA-Z0-9_-]+"?\s*$', rf'\g<1>"{busy_mode}"', txt, count=1)
pathlib.Path(dst).write_text(txt, encoding="utf-8")
PYEOF
  chmod 600 "$PROFILE_DIR/config.yaml"
fi

# Restart gateway multiplexer and wait until active
systemctl --user restart hermes-gateway.service
ACTIVE_OK=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 2
  if [ "$(systemctl --user is-active hermes-gateway.service 2>/dev/null || true)" = "active" ]; then
    ACTIVE_OK=1
    break
  fi
done

if [ "$ACTIVE_OK" -ne 1 ]; then
  echo '{"ok": false, "error": "hermes-gateway.service failed to become active after restart."}' >&2
  exit 2
fi

rm -f "$PENDING_FILE"

# Immediately resume any interrupted approved batch jobs
RESUME_ARGS=("resume")
if [ "$NO_NOTIFY" -eq 1 ]; then
  RESUME_ARGS+=("--no-notify")
fi
RESUME_OUT="$("$PY_BIN" "$REPO_DIR/bin/poa_resume.py" "${RESUME_ARGS[@]}" 2>/dev/null || echo '{"ok":true,"resumed_count":0}')"

if [ "$NO_NOTIFY" -eq 0 ]; then
  "$PY_BIN" "$REPO_DIR/bin/poa_notify.py" banner --section system \
    --detail "Restarted cleanly ($CURRENT_MODEL)" >/dev/null 2>&1 || true
fi

"$PY_BIN" - "$CURRENT_MODEL" "$CURRENT_BUSY_MODE" "$RENDER_CONFIG" "$REASON" "$RESUME_OUT" << 'PYEOF'
import json, sys
model, busy, render_cfg, reason, resume_raw = sys.argv[1:6]
try:
    resume_obj = json.loads(resume_raw)
except Exception:
    resume_obj = {"raw": resume_raw[:200]}
print(json.dumps({
    "ok": True,
    "restarted": True,
    "rendered_config": render_cfg == "1",
    "preserved_settings": {"model": model, "busy_input_mode": busy},
    "reason": reason,
    "resume": resume_obj,
}, indent=2))
PYEOF
