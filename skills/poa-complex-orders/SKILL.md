---
name: poa-complex-orders
description: "Build and execute complex multi-step POA domain buys, sells, auction ladders, subdomain monetization rollouts, and multi-wallet funding plans using Venice's frontier uncensored reasoning model (`abliteration-abliterated-model-large-v2`) with hard BigInt POA caps and Telegram approval buttons."
---

# `poa-complex-orders` — Uncensored Frontier Complex Buy/Sell & Task Planner

Use `~/poa-domains-agent/bin/poa_plan_builder.py` whenever a user asks for a **multi-step or strategic task** such as:
- Acquiring multiple domains / emoji names under a strict POA budget
- Creating a fresh wallet, funding it from another wallet, depositing to escrow, minting/buying domains, setting a primary name, and updating profiles
- Listing multiple domains at fixed prices or staggered POA auction reserves
- Executing a validated multi-item Agent Cart Handoff v2 batch
- Batch-sweeping candidate names & emoji for availability, conflicts, and pricing

> For zero-LLM copy-paste execution playbooks (no planner inference needed), load **`poa-bulk-buy`**, **`poa-bulk-sell-reprice`**, **`poa-auction-ops`**, or **`poa-full-site`** (`poa_market_ops.py`).

## Approved Uncensored Model Routing
- **Complex Planner:** `abliteration-abliterated-model-large-v2` (abliterated GLM-5.3 reasoning flagship, 1M context) — enforced by hard allowlist; censored models are rejected with `CENSORED_MODEL_BLOCKED`.
- **Fast Availability Sweep:** `glm-5-3-flash-uncensored` / direct live MCP quotes.
- **Zero Key Exposure:** Only public `poa1...` addresses, balances, quotes, and market snapshots are sent to the planner; private keys remain strictly local on the Raspberry Pi.

## Workflow

```bash
# 1. Batch availability & emoji conflict sweep across candidates
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_plan_builder.py sweep --names "alpha,beta,🚀,⚡,🔮" --notify

# 2. Build a cap-checked complex buy/sell Execution DAG
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_plan_builder.py build \
  --goal "Buy alpha and beta, set alpha as primary name, and list gamma at 350 POA" \
  --wallet trading \
  --max-poa 500 \
  --names "alpha,beta,gamma" \
  --notify

# 3. Inspect saved plans
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_plan_builder.py list
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_plan_builder.py show --plan-id <plan_id>

# 4. Check unified live status + progress bar + estimated time remaining (ALWAYS run when user asks status/ETA!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py status --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_jobs.py status --edit-card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py status

# 5. Execute multi-domain buys in fast pipelined waves (auto-quotes 100 vs 1,000 POA tiers, skips reserved/unsupported, deposits escrow shortfall only, retries holds/503s idempotently, tracks rolling ETA — NEVER write /tmp scripts!)
# plan.json = [{"name": "aries", "wallet": "TG1-01", "list_sub_price": "111.000000"}, ...]
# Note: omit "price" to auto-quote live standard (100 POA) vs premium/emoji (1,000 POA); list_sub_price must be >= 100.000000 POA (PR #211).
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py buy-many --plan-file /tmp/batch_plan.json --max-poa 4000 --wave-size 3 --report-every 10 --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py buy-many --plan-file /tmp/batch_plan.json --max-poa 4000 --wave-size 3 --report-every 10 --confirm <pdt1_...> --notify

# 6. Fast multi-wallet split funding (in-memory monotonic nonce + bad-nonce self-heal!)
# targets.json = [{"to": "TG2-01", "amount": "1724.137931", "memo": "fund"}, ...]
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py split --from TG2 --targets-file /tmp/split.json --max-poa 50000 --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py split --from TG2 --targets-file /tmp/split.json --max-poa 50000 --confirm <pdt1_...> --notify

# 7. Parallel multi-wallet escrow funding (resumable, staggered wave-size 3, idempotent hold/503 retry, bad-nonce self-heal; use --amount OR --target-escrow!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py fund-escrow --wallets "TG1-01,TG1-02,TG2-01,TG2-02" --target-escrow 1000 --max-poa 4000 --wave-size 3 --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py fund-escrow --wallets "TG1-01,TG1-02,TG2-01,TG2-02" --target-escrow 1000 --max-poa 4000 --wave-size 3 --confirm <pdt1_...> --notify

# 8. Fast in-process multi-auction bidding (exact {"auction","amount"} escrow schema!)
# bids.json = [{"wallet": "TG1-01", "auction": "<id>", "name": "weights", "amount": "100.000000"}, ...]
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py bid-many --bids-file /tmp/bids.json --max-poa 5000 --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_batch.py bid-many --bids-file /tmp/bids.json --max-poa 5000 --confirm <pdt1_...> --notify
```

## Approval, Inline Buttons & Plain-Language Progress Rules
1. **Inline Buttons for Everything Over 1,000 POA (Including Batch Sends!) & All Transfer Questions:** Before executing `poa_batch.py split`, `fund-escrow`, `buy-many`, or `bid-many` when total POA is **over 1,000 POA** (or whenever asking a question about funding/moving POA), run `--dry-run` (without `--notify`) and IMMEDIATELY call the native **`clarify`** tool with a short plain-English summary and clickable choices (`["✅ Approve & run", "❌ Cancel"]`) so **inline buttons appear right under your message** before proceeding!
2. **Hard Cap Guarantee:** `validate_plan_caps()` independently sums every step in integer micros and refuses any plan exceeding `--max-poa`.
3. **Plain Human Language + Inline State Buttons:** Never dump technical terms (`NETWORK_HELD`, `BROADCAST_UNKNOWN`, `sequence`, `checkpoint`, `readiness probe`, `ladder math`, or `/tmp/` filenames) and never send `"nothing new to report"` check-ins. Report progress strictly via `poa_jobs.py status --card` / `--edit-card` (1–2 plain lines with ETA). Whenever a batch needs direction (partial ready vs wait, paused, interrupted, failed, or expired quote), send `poa_notify.py inline <job-partial-ready|job-paused|job-interrupted|job-failed|approval-expired>` — never dead text questions!
4. **Queue Mode & No Ad-Hoc Scripts/Cron:** Submitted buy/sell orders queue automatically behind active work — never stop previous approved tasks. NEVER write `/tmp/*.py` loops or create Hermes `cron` jobs.
