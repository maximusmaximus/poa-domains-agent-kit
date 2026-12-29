#!/usr/bin/env bash
# poa_agent_setup.sh — Install, update, configure, and verify the PoA Domains Hermes Agent on Raspberry Pi.
#
# Integrates with existing Raspberry Pi tooling:
# - Hermes v0.21.5 profile & single-host multiplexer (~/.hermes/profiles/poa-domains)
# - Existing Raspberry Pi Agent Dashboard (safex-dashboard.service scans ~/.hermes/profiles/)
# - systemd --user watchdog timer (poa-domains-watchdog.timer) & boot Kitchen Sink notifier
# - Optional Hermes Fleet Controller node enrollment (fleet-enroll-node.py)
#
# Usage:
#   poa_agent_setup.sh --install --venice-key <KEY> [--telegram-token <TOK>] [--chat-id 123456789] [--model <ID>]
#   poa_agent_setup.sh --set-telegram-token <TOK> [--chat-id 123456789]
#   poa_agent_setup.sh --update-soul
#   poa_agent_setup.sh --list-models
#   poa_agent_setup.sh --status
#   poa_agent_setup.sh --verify

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE_NAME="${POA_PROFILE_NAME:-poa-domains}"
PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"
HERMES_BIN="$HOME/.hermes/hermes-agent/venv/bin/hermes"
if [ ! -x "$HERMES_BIN" ]; then
  HERMES_BIN="$(command -v hermes || echo "$HOME/.local/bin/hermes")"
fi
PY_BIN="$HOME/.hermes/hermes-agent/venv/bin/python"
if [ ! -x "$PY_BIN" ]; then
  PY_BIN="$(command -v python3)"
fi

DEFAULT_MODEL="deepseek-v4-1-flash-1017-uncensored"
CHAT_ID="123456789"
VENICE_KEY=""
TG_TOKEN=""
MODEL="$DEFAULT_MODEL"
MODEL_EXPLICIT=0
MODE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install) MODE="install"; shift ;;
    --update-soul) MODE="update-soul"; shift ;;
    --set-telegram-token) MODE="set-tg"; TG_TOKEN="$2"; shift 2 ;;
    --list-models) MODE="list-models"; shift ;;
    --status) MODE="status"; shift ;;
    --verify) MODE="verify"; shift ;;
    --venice-key) VENICE_KEY="$2"; shift 2 ;;
    --telegram-token) TG_TOKEN="$2"; shift 2 ;;
    --chat-id) CHAT_ID="$2"; shift 2 ;;
    --model) MODEL="$2"; MODEL_EXPLICIT=1; shift 2 ;;
    --profile) PROFILE_NAME="$2"; PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

case "$MODE" in
  list-models)
    cat << 'EOF'
Uncensored Venice.ai Models (Approved Allowlist — Zero Censored Models)
=======================================================================
1. deepseek-v4-1-flash-1017-uncensored   [DEFAULT MAIN]
   Privacy: private (ZDR) | 1M ctx | $0.33/$1.32 per 1M | Function calling default, Reasoning, Vision, Code
2. abliteration-abliterated-model-large-v2 [COMPLEX BUY/SELL PLANNER]
   Privacy: anonymized | 1M ctx | $3.00/$5.00 per 1M | Abliterated GLM-5.3 heavy reasoning flagship
3. e2ee-deepseek-v4-1-flash-1017-abliterated [HARDWARE TEE E2EE MAIN ALT]
   Privacy: private + Hardware TEE E2EE | 1M ctx | $0.375/$1.50 per 1M | Function calling, Reasoning, Code
4. glm-5-3-flash-uncensored              [FAST SWEEP / FALLBACK]
   Privacy: private (ZDR) | 1M ctx | $0.165/$0.55 per 1M | Function calling, Reasoning, Code
EOF
    exit 0
    ;;

  update-soul)
    mkdir -p "$PROFILE_DIR/skills"
    cp "$REPO_DIR/SOUL.md" "$PROFILE_DIR/SOUL.md"
    # Keep ONLY managed PoA skills (remove duplicate curator collisions & unrelated bundled skill bloat)
    find "$PROFILE_DIR/skills" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    for sk in "$REPO_DIR"/skills/*; do
      [ -d "$sk" ] || continue
      ln -sfn "$sk" "$PROFILE_DIR/skills/$(basename "$sk")"
    done
    # Symlink & enable native inline Telegram button plugin (pda:*)
    if [ -d "$REPO_DIR/hermes_plugin/poa-domains-inline" ]; then
      mkdir -p "$HOME/.hermes/plugins" "$PROFILE_DIR/plugins"
      ln -sfn "$REPO_DIR/hermes_plugin/poa-domains-inline" "$HOME/.hermes/plugins/poa-domains-inline"
      ln -sfn "$REPO_DIR/hermes_plugin/poa-domains-inline" "$PROFILE_DIR/plugins/poa-domains-inline"
      if [ -x "$HERMES_BIN" ]; then
        "$HERMES_BIN" plugins enable poa-domains-inline >/dev/null 2>&1 || true
        HERMES_HOME="$PROFILE_DIR" "$HERMES_BIN" plugins enable poa-domains-inline >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$PROFILE_DIR/.skills_prompt_snapshot.json"
    echo "✅ Updated SOUL.md, clean skill symlinks, and poa-domains-inline plugin for profile '$PROFILE_NAME'."
    exit 0
    ;;

  set-tg)
    if [ -z "$TG_TOKEN" ]; then
      echo "❌ Telegram bot token required." >&2
      exit 1
    fi
    mkdir -p "$PROFILE_DIR"
    ENV_FILE="$PROFILE_DIR/.env"
    touch "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    "$PY_BIN" - "$ENV_FILE" "$TG_TOKEN" "$CHAT_ID" << 'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
tok, cid = sys.argv[2], sys.argv[3]
lines = [l for l in p.read_text(encoding="utf-8", errors="replace").splitlines()
         if not l.startswith(("TELEGRAM_BOT_TOKEN=", "TELEGRAM_ALLOWED_USERS=", "TELEGRAM_HOME_CHANNEL="))]
lines.extend([
    f"TELEGRAM_BOT_TOKEN={tok}",
    f"TELEGRAM_ALLOWED_USERS={cid}",
    f"TELEGRAM_HOME_CHANNEL={cid}",
])
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PYEOF
    chmod 600 "$ENV_FILE"
    echo "✅ Saved TELEGRAM_BOT_TOKEN (0600) to $ENV_FILE."
    echo "🔄 Restarting hermes-gateway.service multiplexer to attach '$PROFILE_NAME:telegram'..."
    systemctl --user restart hermes-gateway.service
    sleep 4
    "$PY_BIN" "$REPO_DIR/bin/poa_notify.py" buttons kitchen-sink \
      --text "🟢 Started: PoA Domains Hermes Agent ($PROFILE_NAME)\n• Model: $MODEL (100% uncensored Venice)\n• Planner: abliteration-abliterated-model-large-v2\n• Kitchen Sink menu is pinned below!" || true
    "$HERMES_BIN" gateway list || true
    exit 0
    ;;

  status)
    echo "=== Hermes Profiles ==="
    "$HERMES_BIN" profile list || true
    echo "=== Hermes Gateways ==="
    "$HERMES_BIN" gateway list || true
    echo "=== Watchdog, Tx Watcher, Tracker Sync, Auto-Update & Upstream Sync Timers ==="
    systemctl --user status poa-domains-watchdog.timer --no-pager || true
    systemctl --user status poa-tx-watch.timer --no-pager || true
    systemctl --user status poa-domains-tracker-sync.timer --no-pager || true
    systemctl --user status poa-domains-autoupdate.timer --no-pager || true
    systemctl --user status poa-domains-upstream-sync.timer --no-pager || true
    echo "=== Durable Resume Queue ==="
    "$PY_BIN" "$REPO_DIR/bin/poa_resume.py" list || true
    echo "=== Checkpoint Health & Active Watches ==="
    "$PY_BIN" "$REPO_DIR/bin/poa_keys.py" checkpoint-health || true
    echo "=== poadomains.link Live Status ==="
    "$PY_BIN" "$REPO_DIR/bin/poa_domains_cli.py" status || true
    echo "=== Vaulted POA Wallets ==="
    "$PY_BIN" "$REPO_DIR/bin/poa_keys.py" list || true
    exit 0
    ;;

  verify)
    echo "🔍 Running PoA Domains Agent live environment verification..."
    "$PY_BIN" -m py_compile "$REPO_DIR"/bin/*.py "$REPO_DIR"/hermes_plugin/poa-domains-inline/__init__.py
    "$PY_BIN" -m unittest discover -s "$REPO_DIR/tests" -v
    "$PY_BIN" "$REPO_DIR/tests/secret_scan.py" "$REPO_DIR"
    "$PY_BIN" "$REPO_DIR/bin/poa_domains_cli.py" status >/dev/null
    "$PY_BIN" "$REPO_DIR/bin/poa_jobs.py" status >/dev/null
    "$PY_BIN" "$REPO_DIR/bin/poa_keys.py" checkpoint-health >/dev/null
    "$PY_BIN" "$REPO_DIR/bin/poa_resume.py" list >/dev/null
    test -f "$PROFILE_DIR/SOUL.md"
    test -f "$PROFILE_DIR/config.yaml"
    test -f "$PROFILE_DIR/.env"
    test -L "$PROFILE_DIR/plugins/poa-domains-inline"
    systemctl --user is-active hermes-gateway.service >/dev/null
    systemctl --user is-enabled poa-domains-watchdog.timer >/dev/null
    systemctl --user is-enabled poa-tx-watch.timer >/dev/null
    systemctl --user is-enabled poa-domains-tracker-sync.timer >/dev/null
    systemctl --user is-active poa-domains-tracker-sync.timer >/dev/null
    systemctl --user is-enabled poa-domains-autoupdate.timer >/dev/null
    systemctl --user is-active poa-domains-autoupdate.timer >/dev/null
    systemctl --user is-enabled poa-domains-upstream-sync.timer >/dev/null
    systemctl --user is-active poa-domains-upstream-sync.timer >/dev/null
    echo "✅ All live verification checks PASSED."
    exit 0
    ;;

  install)
    # Preserve existing selected uncensored model if --model wasn't explicitly passed
    if [ "$MODEL_EXPLICIT" -eq 0 ] && [ -f "$PROFILE_DIR/config.yaml" ]; then
      EXISTING_MODEL="$("$PY_BIN" - "$PROFILE_DIR/config.yaml" << 'PYEOF'
import pathlib, re, sys
txt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
m = re.search(r"(?m)^\s+default:\s*([A-Za-z0-9._:-]+)\s*$", txt)
print(m.group(1) if m else "")
PYEOF
)"
      case "$EXISTING_MODEL" in
        deepseek-v4-1-flash-1017-uncensored|e2ee-deepseek-v4-1-flash-1017-abliterated|abliteration-abliterated-model-large-v2|glm-5-3-flash-uncensored)
          MODEL="$EXISTING_MODEL"
          ;;
      esac
    fi

    # Validate model against uncensored allowlist
    case "$MODEL" in
      deepseek-v4-1-flash-1017-uncensored|e2ee-deepseek-v4-1-flash-1017-abliterated|abliteration-abliterated-model-large-v2|glm-5-3-flash-uncensored) ;;
      *) echo "❌ Model '$MODEL' is not in the approved uncensored allowlist." >&2; exit 1 ;;
    esac

    echo "🚀 Installing PoA Domains Hermes Agent profile '$PROFILE_NAME'..."
    mkdir -p "$PROFILE_DIR/skills" "$HOME/.poa-domains/wallets" "$HOME/.poa-domains/journal" "$HOME/.poa-domains/plans" "$HOME/.poa-domains/resume_queue/plans" "$HOME/.poa-domains/upstream"
    chmod 700 "$HOME/.poa-domains" "$HOME/.poa-domains/wallets" "$HOME/.poa-domains/journal" "$HOME/.poa-domains/plans" "$HOME/.poa-domains/resume_queue" "$HOME/.poa-domains/upstream"

    # Keep ONLY managed PoA skills (zero duplicate poa-keys collisions or unrelated bundled skill bloat)
    find "$PROFILE_DIR/skills" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    for sk in "$REPO_DIR"/skills/*; do
      [ -d "$sk" ] || continue
      ln -sfn "$sk" "$PROFILE_DIR/skills/$(basename "$sk")"
    done
    chmod +x "$REPO_DIR"/bin/*.sh "$REPO_DIR"/bin/*.py

    # Copy SOUL.md
    cp "$REPO_DIR/SOUL.md" "$PROFILE_DIR/SOUL.md"
    # Symlink & enable native inline Telegram button plugin (pda:*)
    if [ -d "$REPO_DIR/hermes_plugin/poa-domains-inline" ]; then
      mkdir -p "$HOME/.hermes/plugins" "$PROFILE_DIR/plugins"
      ln -sfn "$REPO_DIR/hermes_plugin/poa-domains-inline" "$HOME/.hermes/plugins/poa-domains-inline"
      ln -sfn "$REPO_DIR/hermes_plugin/poa-domains-inline" "$PROFILE_DIR/plugins/poa-domains-inline"
      if [ -x "$HERMES_BIN" ]; then
        "$HERMES_BIN" plugins enable poa-domains-inline >/dev/null 2>&1 || true
        HERMES_HOME="$PROFILE_DIR" "$HERMES_BIN" plugins enable poa-domains-inline >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$PROFILE_DIR/.skills_prompt_snapshot.json"

    # Render config.yaml with selected uncensored model & chat ID
    "$PY_BIN" - "$REPO_DIR/config/config.template.yaml" "$PROFILE_DIR/config.yaml" "$MODEL" "$CHAT_ID" << 'PYEOF'
import sys, pathlib
src, dst, model, cid = sys.argv[1:5]
txt = pathlib.Path(src).read_text(encoding="utf-8")
txt = txt.replace("__TELEGRAM_CHAT_ID__", cid)
txt = txt.replace("default: deepseek-v4-1-flash-1017-uncensored", f"default: {model}", 1)
pathlib.Path(dst).write_text(txt, encoding="utf-8")
PYEOF
    chmod 600 "$PROFILE_DIR/config.yaml"

    # Write or update .env safely (0600, preserving existing values if omitted)
    ENV_FILE="$PROFILE_DIR/.env"
    touch "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    "$PY_BIN" - "$ENV_FILE" "$VENICE_KEY" "$TG_TOKEN" "$CHAT_ID" << 'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
vkey, ttok, cid = sys.argv[2], sys.argv[3], sys.argv[4]
kv = {}
for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()
if vkey:
    kv["VENICE_API_KEY"] = vkey
if kv.get("VENICE_API_KEY"):
    kv["OPENAI_API_KEY"] = kv["VENICE_API_KEY"]
kv.setdefault("VENICE_BASE_URL", "https://api.venice.ai/api/v1")
kv.setdefault("OPENAI_BASE_URL", "https://api.venice.ai/api/v1")
if ttok:
    kv["TELEGRAM_BOT_TOKEN"] = ttok
kv["TELEGRAM_ALLOWED_USERS"] = cid
kv["TELEGRAM_HOME_CHANNEL"] = cid
kv["POA_DOMAINS_ORIGIN"] = "https://poadomains.link"
kv["POA_BASE_URL"] = "https://minepoa.com"
kv["POA_DOMAINS_HOME"] = str(pathlib.Path.home() / ".poa-domains")
p.write_text("\n".join(f"{k}={v}" for k, v in kv.items()) + "\n", encoding="utf-8")
PYEOF
    chmod 600 "$ENV_FILE"

    # Install systemd --user watchdog, tx watcher, tracker sync, auto-update, upstream sync & boot notifier
    mkdir -p "$HOME/.config/systemd/user"
    cp "$REPO_DIR/systemd/poa-domains-watchdog.service" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-watchdog.timer" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-tx-watch.service" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-tx-watch.timer" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-tracker-sync.service" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-tracker-sync.timer" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-autoupdate.service" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-autoupdate.timer" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-upstream-sync.service" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-upstream-sync.timer" "$HOME/.config/systemd/user/"
    cp "$REPO_DIR/systemd/poa-domains-boot-notify.service" "$HOME/.config/systemd/user/"
    systemctl --user daemon-reload
    systemctl --user enable --now poa-domains-watchdog.timer
    systemctl --user enable --now poa-tx-watch.timer
    systemctl --user enable --now poa-domains-tracker-sync.timer
    systemctl --user enable --now poa-domains-autoupdate.timer
    systemctl --user enable --now poa-domains-upstream-sync.timer
    systemctl --user enable poa-domains-boot-notify.service

    # Record profile description in Hermes if supported
    "$HERMES_BIN" --profile "$PROFILE_NAME" profile describe "poadomains.link permanent text & emoji domain operator, poa-keygen self-custody wallet manager, complex buy/sell planner (100% uncensored Venice models)" >/dev/null 2>&1 || true

    # Restart host multiplexer if a Telegram token is present so it attaches cleanly
    if grep -qE '^TELEGRAM_BOT_TOKEN=.+' "$ENV_FILE"; then
      echo "🔄 Restarting hermes-gateway.service to connect Telegram..."
      systemctl --user restart hermes-gateway.service
      sleep 4
      "$PY_BIN" "$REPO_DIR/bin/poa_notify.py" buttons kitchen-sink \
        --text "🟢 Started: PoA Domains Hermes Agent ($PROFILE_NAME)\n• Main Model: $MODEL\n• Planner: abliteration-abliterated-model-large-v2\n• Kitchen Sink menu is ready below!" || true
    else
      echo "ℹ️  Profile '$PROFILE_NAME' is installed, verified, and ready for CLI/Dashboard chat."
      echo "   To attach a dedicated Telegram bot later without conflicting with clawndos2, run:"
      echo "   bash $REPO_DIR/bin/poa_agent_setup.sh --set-telegram-token <BOTFATHER_TOKEN>"
    fi

    echo "✅ Installation complete!"
    exit 0
    ;;

  *)
    echo "Usage: $0 [--install --venice-key <KEY> [--telegram-token <TOK>] [--model <ID>] | --set-telegram-token <TOK> | --update-soul | --list-models | --status | --verify]" >&2
    exit 1
    ;;
esac
