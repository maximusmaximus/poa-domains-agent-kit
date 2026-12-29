---
name: poa-bulk-sell-reprice
description: "Zero-waste 1-command bulk resale, repricing, cancellation, and subname monetization playbooks via poa_market_ops.py. Enforces 100 POA standard and 50 POA *.coupon floors, skips already-listed/ESCROW_TITLE_RESERVED names cleanly, uses button-only approval, and runs detached with live ETA."
---

# `poa-bulk-sell-reprice` — Low-Inference Bulk Resale & Repricing

Use **`poa_market_ops.py`** — never loop `escrow-cmd` or `reprice` one domain per LLM turn.

```bash
# 1. Inspect owned domains merged with live market status (read-only)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py inventory --all --out /tmp/inv.json --card

# 2. Bulk fixed-price list/resell (items.json = ["a","b"] OR [{"name":"a","wallet":"k01","price":"250"}] OR {"name":"wallet"})
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py list-many --items-file /tmp/items.json --default-price 250 --dry-run --notify

# 3. Bulk reprice open fixed or subname listings in 1 step (cancel + relist)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py reprice-many --items-file /tmp/reprice.json --kind fixed --default-price 400 --dry-run --notify

# 4. Bulk open subname minting on root domains (>= 100 POA)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py list-sub-many --items-file /tmp/roots.json --default-price 100 --dry-run --notify

# 5. Bulk cancel open listings/auctions/subname listings
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py cancel-many --items-file /tmp/cancel.json --kind fixed --dry-run --notify

# 6. Check live auto-settlement payout queue after sales (never run manual settle loops!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py reconcile-orders --card --notify
```

## Rules (Zero Back-and-Forth)
- Floors checked locally before signing: **`>= 100 POA`** standard / subnames, **`>= 50 POA`** for `*.coupon` resales.
- `ESCROW_TITLE_RESERVED` / already-listed domains are cleanly **skipped** (not counted as failures).
- **STOP after `--dry-run --notify`** — user taps `✅ Approve & Launch` once; job runs detached with `hermes-tg-kit` progress card & `⏸ Pause` / `⏹ Stop`.
