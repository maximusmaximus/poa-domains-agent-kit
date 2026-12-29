---
name: poa-full-site
description: "Complete 1-command capability map for using poadomains.link agentically to its fullest potential with minimal inference: discovery, minting, coupons, resale, repricing, auctions, subnames, profiles/avatars, primary names, transfers, prize pools, account lookup, site health, reconciliation, and hermes-tg-kit UX."
---

# `poa-full-site` — Complete `poadomains.link` Agentic Index

Pick **ONE** flat command (all under `/home/poa-user/poa-domains-agent/bin/` with `/home/poa-user/.hermes/hermes-agent/venv/bin/python`):

| Goal | Single Command |
|---|---|
| Live health of all 12 site endpoints | `poa_domains_cli.py site-check --card` |
| Unified native + escrow balances | `poa_domains_cli.py portfolio --card` |
| Parallel escrow balance report | `poa_market_ops.py escrow-report --all --include-poaswap --card` |
| Holdings grouped by roots & subs | `poa_market_ops.py holdings-summary --all --include-poaswap --card` |
| Owned domains + market status | `poa_market_ops.py inventory --all --card` |
| Check/quote domain or emoji | `poa_domains_cli.py check --name <name>` |
| Paginated live auctions/listings | `poa_market_ops.py market-dump --phase live --card` |
| Public activity feed | `poa_domains_cli.py activity --limit 10 --card` |
| Settlement backlog & native/escrow check | `poa_domains_cli.py reconcile-orders --card --notify` |
| Live jobs, progress bar & ETA | `poa_jobs.py status --card` (`--edit-card`) |
| Bulk buy / fixed listings / fund / split | See **`poa-bulk-buy`** (`poa_batch.py buy-many`, `buy-fixed-many`, `fund-escrow`) |
| Bulk list / reprice / subname / cancel | See **`poa-bulk-sell-reprice`** (`poa_market_ops.py`) |
| Bulk open auctions / ladder / bidwatch | See **`poa-auction-ops`** (`poa_market_ops.py ladder`, `reladder`, `bidwatch`) |
| Single root / subname mint | `poa_domains_cli.py buy-new` / `buy-sub` (`--dry-run --notify`) |
| Redeem `*.coupon` for root domain | `poa_domains_cli.py redeem-coupon --wallet <w> --coupon <c.coupon> --target <root> --dry-run --notify` |
| Upload avatar & set MDX profile | `poa_domains_cli.py upload-avatar --file <img>` + `poa_market_ops.py profile-set --name <d> --wallet <w> --description-file <f> --dry-run --notify` |
| Primary name / records / transfer | `poa_domains_cli.py title --action <setPrimaryName\|setRecords\|transfer> --params-json '<j>' --dry-run --notify` |
| Web-UI pasted escrow command | `poa_domains_cli.py sign-command --file /tmp/cmd.json --submit --dry-run --notify` |
| Prize pools (1-step direct memo) | Send `>= 10 POA` to `depositAddress` w/ memo `prize:<daily\|weekly>[:<buyers\|sellers\|combined>]` |
| Withdraw escrow credit | `poa_domains_cli.py escrow-cmd --wallet <w> --action withdraw --params-json '{"amount":"100.000000"}' --dry-run --notify` |
| Accept Terms / validate Cart v2 | `poa_domains_cli.py agree-terms --wallet <w> --dry-run --notify` / `cart-validate --file <f>` |
| Sync latest `hermes-tg-kit` | `bash /home/poa-user/poa-domains-agent/bin/sync_hermes_tg_kit.sh` |

## Zero-Waste Guarantee
- Never write `/tmp/*.py` loops; never copy confirm tokens; stop after `--dry-run --notify` for the Telegram inline button tap (`pda:confirm:*`).
- Shared Telegram UX/ETA/playbook runtime is vendored from `maximusmaximus/hermes-tg-kit` (`vendor/hermes_tg_kit/`, pinned in `hermes_tg_kit.lock.json`).
