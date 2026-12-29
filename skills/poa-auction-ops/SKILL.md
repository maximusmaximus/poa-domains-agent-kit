---
name: poa-auction-ops
description: "Zero-waste 1-command POA auction playbooks replacing ad-hoc auction scripts: paginated market-dump (bypasses REST 50-row cap), bulk open-many auctions, round-robin bid-wave builder (never bids own listing), multi-round resumable reladder, and rotating bidwatch. Button-gated with live ETA and cooperative pause/stop."
---

# `poa-auction-ops` — Low-Inference Auctions, Ladders & Bid Watch

Replaces all ad-hoc `/tmp` auction scripts with **`poa_market_ops.py`** + **`poa_batch.py bid-many`**.

```bash
# 1. Paginated live auction scan (bypasses REST 50-row cap; add --wallet-owned to filter yours)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py market-dump --phase live --kind auction --out /tmp/live_aucs.json --card

# 2. Bulk open POA auctions with reserve price -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py open-many --items-file /tmp/aucs.json --default-reserve 110 --dry-run --notify

# 3. Build round-robin bid wave (never assigns a wallet its own listing or current high payer)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py bid-wave --plan-file /tmp/owned_map.json --amount 121 --wallets "k01,k02,k03,k04" --out /tmp/bids.json

# 4. Execute prepared bid wave -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py bid-many --bids-file /tmp/bids.json --max-poa 10000 --dry-run --notify

# 5. Multi-round resumable reladder (re-list settled + escalate open + wait wave close) -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py reladder --names-file /tmp/owned_map.json --cap 500 --max-poa 50000 --rounds 12 --step 1.20 --big-step 1.50 --wait-min 10 --dry-run --notify

# 6. Config-driven rotating bidwatch (plan.json = {"domain": ["W1","W2","W3"]}) -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py bidwatch --plan-file /tmp/watch.json --cap 1000 --max-poa 5000 --dry-run --notify

# 7. Multi-account rotating auction ladder (replaces domain_ladder.py; --run-once for systemd timers) -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_market_ops.py ladder --names "lot1,lot2" --accounts "k02,k03,k04,k06" --base 100 --step 1.20 --max-mult 2.0 --interval-min 20 --max-poa 5000 --dry-run --notify
```

## Rules (Zero Back-and-Forth)
- Every mutation uses `pda:confirm:batch` inline approval + detached `systemd-run --user --scope` execution — **never** ask `"say Go"` or write scratch loops.
- Cooperative `⏸ Pause` holds in-place (resumes on `▶️ Resume Now`), `⏹ Stop` exits cleanly and preserves state for resume.
- Check live status & ETA with `poa_market_ops.py status` (dead PIDs auto-clear; no bogus multi-day ETAs).
- If an older untracked `auction-reladder.py` logs `fund dry exit=0 token=no`, that is caused by `POA_REQUIRE_BUTTON_CONFIRM` redacting raw `pdt1_` tokens — switch to `poa_market_ops.py reladder --dry-run --notify` instead of bypassing the button gate. See `skills/poa-domains/references/ERROR_RESOLUTION.md`.
