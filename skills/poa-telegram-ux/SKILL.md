---
name: poa-telegram-ux
description: "Clean mobile Telegram formatting for PoA Domains: pre-formatted --card summaries, Kitchen Sink bottom menu, button-first approvals, and 1-2 line Status + Time Left (ETA) process updates."
---

# `poa-telegram-ux` — Plain Human Language, Inline Approvals & Mobile Cards

Four ironclad rules:
1. **Direct-Action Chat Only (Platform Status -> Top Pinned Bar):** Chat messages are strictly for the user's direct actions, replies, and approvals. Platform/store/network pauses, checkpoint lag, background syncs, and watchdog health NEVER send chat messages — they silently edit the single pinned top status bar (`poa_notify.py banner`) in-place via `editMessageText` with zero notifications. Keep all direct replies to **1–2 short plain-English lines**, zero technical jargon (`BROADCAST_UNKNOWN`, `NETWORK_HELD`, `sequence`, `checkpoint`, `readiness probe`, `nonce guard`, `dry-run token`, script filenames, raw hashes).
2. **Inline Buttons (`clarify` tool) for Transfer Questions & Everything Over 1,000 POA:** Before ANY transfer, wallet funding, escrow funding, or batch send **over 1,000 POA** (including `poa_batch.py split`, `fund-escrow`, `buy-many`, `bid-many`, `poa_keys.py transfer`), OR whenever asking any question about moving funds, run `--dry-run` (without `--notify`) and call the native **`clarify`** tool with plain-English `question` + clickable `choices` so **inline buttons appear directly on your message** before proceeding!
3. **Use Built-In `--card` Outputs Verbatim:** For Balances/Escrow (`portfolio --card`), Domains (`owner --all --card`), Market (`market --phase live --card`), Subnames (`subnames --open-only --card`), Activity (`activity --limit 10 --card`), and Status (`status --card`), return the pre-formatted card directly — NEVER rewrite structured cards into dense prose paragraphs or wrap wallet lists in backtick code blocks.
4. **Queue Mode & Persistent Kitchen Sink:** New buys/sells queue automatically behind active work (never stop active batches). Keep the Kitchen Sink menu pinned; never call `poa-tg-buttons.sh post` on read-only queries.

## 1. Clean Data Card Commands (Always Use `--card` for Telegram Replies)

```bash
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py portfolio --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py owner --all --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py escrow-account --all --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py market --phase live --limit 12 --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py subnames --open-only --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py activity --limit 10 --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py status --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py balance --all --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py accounts --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_tracker.py session --card
```

## 2. Live Status, Time Left (ETA) & Process Updates

ALWAYS use **`poa_jobs.py`** when the user asks `"status?"`, `"what's running?"`, or `"how much time left?"` — it unifies `poa_batch.py`, durable resume tickets, live `/proc` workers (including single domain orders & external scripts like `buy100.py` / `auction-reladder.py`), pending approval countdowns, and confirming transfers!

```bash
# Unified plain-English status + progress bar + ETA card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py status --card

# Post or edit the single live ETA progress card in-place (with Refresh ETA / Pause / Stop inline buttons!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py status --edit-card

# Publish live progress + ETA from any multi-step script
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py record --job "Buying domains" --done 12 --total 40 --step "k08" --update-card --update-banner

# Cooperative controls (safe at wave boundaries — zero corrupted txs)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py pause
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py resume
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py stop

# Transient floating pop-up pill (sendMessageDraft, best-effort)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py pill --text "⏳ Working on your order (~20s)..."

# Direct-action lifecycle alerts (1–2 lines max)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py started --name "Batch Buy (0/40)" --eta "~9m left"
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py completed --name "Listed domain" --summary "800 POA (TG2-03)" --preset post
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py in-flight --name "Transfer 100 POA" --id "<txid>" --preset post
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py failed --name "Buy domain" --reason "That name isn't available." --safety "🛡️ No POA was spent." --preset job-failed
```

## 3. State-Based Inline Buttons (`poa-domains-inline` `pda:*` — Zero Dead Text Questions!)

Every state where the agent needs **approval, choice, or direction** MUST attach inline buttons right under the message (via `poa_notify.py inline <preset>`, `poa_notify.py ask-inline`, or native `clarify`):

| Task State | Preset (`poa_notify.py inline <preset> --text "..."`) | Buttons Rendered |
|---|---|---|
| Single spend `<= 1,000 POA` | `confirm-spend` | `✅ Approve Spend` · `❌ Cancel` · `🔍 Details` · `🪙 Balances` |
| Spend / transfer `> 1,000 POA` | `confirm-large-spend` | `✅ Approve Full Send` · `🧪 0.1 POA Test First` · `🔍 Details` · `❌ Cancel` |
| Multi-wallet batch (`buy-many`, `fund-escrow`, `split`, `bid-many`) | `confirm-batch` | `✅ Approve & Launch` · `❌ Cancel` · `🔍 Details` · `📋 Live Status` |
| Signing / listing / auction / reprice / coupon / transfer | `confirm-key` | `🔑 Approve & Sign` · `❌ Cancel` · `🔍 Details` · `💼 My Domains` |
| Complex multi-step plan DAG | `confirm-plan` | `✅ Approve Full Plan` · `▶️ Step-by-Step` · `🔍 Details` · `❌ Abort Plan` |
| Accounts Tracker update | `confirm-tracker` | `✅ Approve Tracker Update` · `❌ Cancel` · `🔍 Details` |
| Active running task (live ETA card) | `job-running` | `🔄 Refresh ETA` · `⏸ Pause After Wave` · `⏹ Stop Job` |
| Paused / waiting on store hold | `job-paused` | `▶️ Resume Now` · `🔄 Refresh Status` · `⏹ Stop Job` |
| Interrupted after reboot / update | `job-interrupted` | `▶️ Resume From Checkpoint` · `📋 Check Progress` · `🗑️ Discard Job` |
| Some items ready, others settling | `job-partial-ready` | `🚀 Launch Ready Now` · `⏳ Wait For All` · `🔄 Refresh Status` · `❌ Cancel` |
| Failed step (recoverable) | `job-failed` / `retry` | `🔄 Safe Retry` · `⏭️ Skip & Continue` · `📋 Check Status` · `❌ Cancel` |
| Stale / expired approval | `approval-expired` | `🔄 Refresh Quote` · `📋 Check Status` · `❌ Cancel` |
| Deposit confirmed & ready | `escrow-detect-ready` | `🔎 Run Escrow Detect` · `📋 Check Status` · `🪙 Balances` |
| Order reconciliation / settle check | `reconcile-orders` | `🔄 Re-Check Orders` · `🩺 Site Health` · `📋 Live Status` · `🪙 Balances` · `💼 My Domains` |
| General direction request (NO `"Say go"`!) | `needs-direction` | `🔎 Check Orders` · `🩺 Site Health` · `📋 Live Status` · `🪙 Balances` |
| Custom question / direction | `poa_notify.py ask-inline --question "..." --option "A" --option "B"` | Dynamic clickable options + `❌ Cancel` |

```bash
# Examples — NEVER write plain-text questions like "launch now or wait?"!
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py inline job-partial-ready --text "102 listings are ready while 270 are still settling — how should we proceed?"
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py ask-inline --question "Which price should we list at?" --option "110 POA" --option "150 POA" --option "250 POA"
# Bottom navigation menu presets (ReplyKeyboardMarkup)
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh kitchen-sink
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh tracker --text "📒 PoA Accounts Tracker:"
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_notify.py pick-tracker-account --question "📒 Pick tracked account:"
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh keys
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh domains
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh auctions
/home/poa-user/poa-domains-agent/bin/poa-tg-buttons.sh network
```

## 4. Clean Formatting Checklist
- **ALWAYS use native `clarify` inline buttons** for transfer questions and any transfer/escrow fund/batch send **over 1,000 POA** BEFORE proceeding (do NOT double-send `poa-tg-buttons.sh confirm-spend` alongside `clarify`).
- **Plain English ONLY:** Translate technical states into normal language (`"network is briefly paused"`, `"transfers are still confirming"`). Never mention `BROADCAST_UNKNOWN`, `NETWORK_HELD`, `NODE_DEGRADED`, `sequence`, `checkpoint`, `nonce guard`, `readiness probe`, `buynew_iss...`, or script names unless asked `"details"`.
- **NEVER call `poa-tg-buttons.sh post` on read-only taps** (it sends an orphan `"What next?"` message; the persistent Kitchen Sink menu is already pinned).
- **No `$HOME` / `; echo` / `cd &&` in tool calls:** Always run a single flat command with `/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/...`.
- **No backtick blobs:** NEVER wrap wallet lists or balance summaries in inline code ticks.
- **Clean human numbers:** `80,990.9 POA`, `1,300 POA`, `100 POA` — never `.000000` or raw 64-char hashes in normal chat.
- **Friendly Error Recovery:** Never paste raw Python tracebacks or `ImportError` strings into chat. Translate errors into 1 plain-English line confirming POA safety (`"No POA was moved."`), attach `retry` / `needs-direction` inline buttons, and stop early instead of spinning to max tool iterations. See `skills/poa-domains/references/ERROR_RESOLUTION.md`.
- Always use real newlines (zero literal `\n`).
