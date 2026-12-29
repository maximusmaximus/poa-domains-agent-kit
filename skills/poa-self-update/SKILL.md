---
name: poa-self-update
description: "Sync with upstream poadomains.link (maximusmaximus/poa-domains) and maximusmaximus/poa-domains-agent-kit, update tooling & skills using uncensored Venice inference behind unit-test & secret-scan rollback gates, restart safely preserving all settings, and inspect or auto-resume interrupted batch jobs."
---

# `poa-self-update` — Upstream Sync, Self-Update, Safe Restart & Auto-Resume

Use these built-in scripts (flat literal `/home/poa-user/...` commands only) to keep your tooling and skills synced with the latest `poadomains.link` domain service updates, restart without losing settings, and resume any interrupted orders automatically.

## 1. Check & Sync Upstream Domain Service (`maximusmaximus/poa-domains` + live `poadomains.link`)

```bash
# Read-only check: compares upstream git HEAD + live /v1/capabilities + /v1/escrow/capabilities + MCP tools + live minepoa.com engine/params pin drift
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_self_update.py check

# Refresh skills/poa-domains/references/UPSTREAM_PROTOCOL.md from live capabilities + upstream docs (no LLM call)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_self_update.py sync-docs

# Full inference-powered self-update: syncs upstream, uses uncensored Venice inference to apply allowlisted
# tooling & skill updates, runs full unittest + secret_scan.py (auto-rolls back on failure), commits locally
# (and pushes if deploy key is writable), refreshes live SOUL/skills, and restarts safely if needed.
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_self_update.py apply --notify --restart-if-needed
```

**Automatic Schedule:** `poa-domains-upstream-sync.timer` runs `poa_self_update.py apply --notify --restart-if-needed` every hour automatically.

## 2. Pull Latest Agent Repo Updates (`maximusmaximus/poa-domains-agent-kit`)

```bash
# Pulls origin/main (rebasing clean local self-update commits if present), runs unittest + secret_scan.py
# (rolls back cleanly on any failure), refreshes SOUL/skills/systemd units, preserves all live profile
# settings (model, chat ID, queue mode, .env), and triggers a safe restart only when needed.
bash /home/poa-user/poa-domains-agent/bin/poa_autoupdate.sh
```

**Automatic Schedule:** `poa-domains-autoupdate.timer` checks and pulls `origin/main` every 30 minutes automatically.

## 3. Settings-Preserving Safe Restart (Never Kills In-Flight Orders!)

```bash
# Preview what a safe restart would do (shows if any batch is currently active)
bash /home/poa-user/poa-domains-agent/bin/poa_restart_safe.sh --dry-run

# Safely refresh SOUL/skills/config (preserving current uncensored model, queue mode, chat ID & .env),
# defer restart if a batch is actively running, or restart cleanly and immediately resume any interrupted jobs.
bash /home/poa-user/poa-domains-agent/bin/poa_restart_safe.sh
```

- If ANY batch (`buy-many`, `fund-escrow`, `split`, `bid-many`), single domain write, or background script is actively running (`poa_jobs.py is-busy`), `poa_restart_safe.sh` records a deferred restart marker and waits — `poa_watchdog.py` automatically completes the restart as soon as active work finishes. Both `poa_agent_setup.sh --update-soul` and `poa_autoupdate.sh` also symlink & enable the native `poa-domains-inline` (`pda:*`) Telegram plugin.

## 4. Durable Auto-Resume Queue (`poa_resume.py`)

Every user-approved `poa_batch.py` job (`buy-many`, `fund-escrow`, `split`, `bid-many`) automatically persists a durable HMAC-signed resume ticket (including a durable copy of its plan file outside `/tmp`) and checkpoints progress on every wallet/domain.

If the Pi reboots, loses power, or the gateway restarts mid-job, **`poa-domains-boot-notify.service`**, **`poa_restart_safe.sh`**, and **`poa_watchdog.py`** automatically resume the exact remaining items without double-spending.

```bash
# List queued, running, and recently completed resumable jobs
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_resume.py list

# Check whether any resumable job currently has a live worker PID
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_resume.py active

# Preview or trigger resume of any interrupted approved jobs
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_resume.py resume --dry-run
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_resume.py resume

# Cancel a paused/interrupted job if the user explicitly asks to stop it
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_resume.py cancel --job-id <job_id>
```

## 5. Safety Boundaries (Always Enforced)
- Self-updates may **ONLY** touch allowlisted tooling and skill files (`skills/*`, `SOUL.md`, `bin/poa_domains_cli.py`, `bin/poa_batch.py`, `bin/poa_http.py`) and **NEVER** touch `.env`, wallets, `poa_confirm.py`, `poa_keys.py`, `poa_crypto.py`, `poa_resume.py`, or `secret_scan.py`.
- Every self-update MUST pass `py_compile`, the full `unittest` suite, and `tests/secret_scan.py` before committing or activating.
- Report self-updates and restarts to the user in **1–2 short plain-English lines** — never dump diffs, commit hashes, or raw test logs unless asked.
