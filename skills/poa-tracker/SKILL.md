---
name: poa-tracker
description: "Follow, refresh, and manage Max Infeld's Proof of Agent Accounts Tracker (balances, domains, listings, auctions, ATP-20/721 tokens, notes, tags, and directory sync) via secure Bearer-only session auth, periodic 30m updates, and Telegram Kitchen Sink buttons."
---

# `poa-tracker` — Max Infeld's PoA Accounts Tracker

Connects `poa-domains` to Max Infeld's Proof of Agent Accounts Tracker (`https://poa-tracker.example.workers.dev`) with strict OPSEC, automatic 1-hour session token exchange, periodic 30-minute background updates (`poa-domains-tracker-sync.timer`), and Kitchen Sink Telegram buttons.

---

## 1. Strict Security & Scope Rules (NON-NEGOTIABLE)

1. **Header-Only Auth & Zero Redirects:** `poa_tracker.py` ALWAYS refuses redirects (`--max-redirs 0`) and sends `Authorization: Bearer <access_token>` in headers ONLY — NEVER place `poalnk_...` or `poases_...` in a URL, query string, path, CLI argv, or chat output.
2. **Automatic Session Exchange:** Credentials live strictly in `0600` `~/.poa-domains/tracker_auth.json`. If a session expires (`HTTP 401`), `poa_tracker.py` re-exchanges automatically. If the exchange itself returns `401` (`LINK_REVOKED_OR_EXPIRED`), STOP immediately and ask Max for a fresh private link.
3. **Never Ask For / Store / Send Secrets:** NEVER send private keys, seed phrases, or API keys to the tracker.
4. **Main Treasury Label-Only:** Always refer to `Main Treasury` by its label only; its address is never granted and never included.
5. **Read & Directory Metadata ONLY (Never Moves Funds):** The tracker API CANNOT move funds, sign, send, stake, bid, list, or buy. Refuse any request trying to move funds through the tracker.
6. **Core Wallet Protection:** Entries with `core: true` can ONLY update `group`, `notes`, and `tags` — never `label` or `address`, and can NEVER be removed.
7. **Gentle Rate Limits:** Stay well below 60 req/min (`poa_tracker.py` paces batch syncs automatically).

---

## 2. Read Tracked Accounts & Request Refresh (One Flat Command!)

```bash
# Clean Mobile Cards (Send --card Verbatim!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py accounts --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py accounts --group "Domains Testing" --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py account --id main-treasury --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py account --id dt1 --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py session --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py refresh-status --card

# Request read-only collector snapshot refresh (never moves funds)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py refresh --notify
```

---

## 3. Directory Management & Local Wallet Sync (ALWAYS `--dry-run --notify` -> `--confirm`)

Every directory mutation (`add`, `update`, `remove`, `sync-local`) mints a single-use HMAC `pdt1_...` token and shows the **`confirm-tracker`** Telegram button (`✅ Approve Tracker Update` | `❌ Cancel`).

```bash
# Add a new directory entry (public poa1 address optional; NEVER private keys!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py add --label "TG1-01" --group "PoA Domains" --address <poa1_addr> --tags "poa-domains,active" --notes "Domains desk wallet" --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py add --label "TG1-01" --group "PoA Domains" --address <poa1_addr> --tags "poa-domains,active" --notes "Domains desk wallet" --confirm <pdt1_...> --notify

# Update an entry (core wallets: --group, --notes, --tags ONLY!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py update --id dt1 --notes "Active listing desk" --tags "domains,active" --dry-run --notify

# Remove an agent-added entry (core wallets blocked automatically)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py remove --id <entry_id> --dry-run --notify

# Reconcile local public poa1 wallets -> Tracker directory (public addresses ONLY)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py sync-local --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py sync-local --confirm <pdt1_...> --notify
```

---

## 4. Kitchen Sink Buttons & Dynamic Picker

```bash
# Open Tracker sub-menu
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh tracker --text "📒 PoA Accounts Tracker — choose an action:"

# Dynamic tappable picker for live tracked accounts
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py pick-tracker-account --question "📒 Pick a tracked account to inspect or update:"
```

---

## 5. Regular Automated Updates (`poa-domains-tracker-sync.timer`)

`poa-domains-tracker-sync.timer` runs `poa_tracker.py poll-update --refresh-if-stale-min 120` every 30 minutes to keep `~/.poa-domains/tracker_snapshot.json` fresh, automatically request read-only collector refreshes when the snapshot is >2h old, silently notify Telegram ONLY when meaningful changes (`>= 100 POA`, domain, listing, or auction deltas) occur, and alert Max immediately if the link ever expires or is revoked.
