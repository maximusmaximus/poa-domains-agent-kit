---
name: poa-bulk-buy
description: "Zero-waste 1-command bulk domain buying playbooks: batch availability/quote sweep, shortfall-only escrow funding, multi-wallet native split funding, pipelined multi-domain root buys, and subdomain mint rollouts. Always --dry-run --notify -> ONE inline button tap -> detached execution with live ETA."
---

# `poa-bulk-buy` — Low-Inference Bulk Domain Acquisition

Run **ONE flat command** — never loop `buy-new` by hand or write `/tmp/*.py` scripts.

```bash
# 1. Fast availability + 100 vs 1,000 POA tier sweep (read-only)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_plan_builder.py sweep --names "alpha,beta,gamma,🚀" --notify

# 2. Check native vs escrow balance before funding (native NEVER credits escrow!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py portfolio --card

# 3. Split native POA across wallets (monotonic nonce + self-heal) -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py split --from TG2 --targets-file /tmp/split.json --max-poa 50000 --dry-run --notify

# 4. Fund escrow shortfall only (resumable wave batch) -> STOP for button tap
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py fund-escrow --wallets "TG1-01,TG1-02,TG2-01" --target-escrow 1000 --max-poa 3000 --wave-size 3 --dry-run --notify

# 5. Bulk buy root domains (optional list_sub_price >= 100 POA) -> STOP for button tap
# plan.json = [{"name": "aries", "wallet": "TG1-01", "list_sub_price": "111.000000"}]
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py buy-many --plan-file /tmp/buy.json --max-poa 4000 --wave-size 3 --report-every 10 --dry-run --notify

# 6. Bulk buy open fixed-price listings (replaces buyback.sh.py; NOT bid-many!) -> STOP for button tap
# listings.json = [{"wallet": "TG2-30", "auction": "<64hex>", "name": "alpha", "amount": "125"}]
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py buy-fixed-many --listings-file /tmp/listings.json --max-poa 5000 --dry-run --notify

# 7. Mint a single subdomain (auto-resolves parentDeedId + ownerVersion)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py buy-sub --wallet TG1-01 --name label.parent --wait-hold 600 --dry-run --notify
```

## Rules (Zero Back-and-Forth)
- Omit `price` in `buy.json` to auto-quote live `100 POA` standard vs `1,000 POA` premium/emoji.
- **STOP after `--dry-run --notify`** — tapping `✅ Approve & Launch` runs detached with live ETA + `⏸ Pause` / `⏹ Stop` buttons and zero extra LLM turns.
- Check live status anytime with `poa_jobs.py status --card`.
