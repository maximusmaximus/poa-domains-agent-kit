# PoA Domains Agent Kit (`poa-domains-agent-kit`)

Open-source, generic **Hermes Agent** toolkit for **[poadomains.link](https://poadomains.link)**, **[poa-keygen](https://maximusmaximus.github.io/poa-keygen/)**-compatible offline self-custody wallets, multi-account auction campaigns, and **Proof of Agent** (`minepoa.com`) over Telegram — with automated CI/CD, button-only approval gates, and zero-LLM inline handlers.

## What's Included

- **Full `poadomains.link` CLI (`bin/poa_domains_cli.py`):** Remote MCP (`2025-11-25`) + REST + local Ed25519 signing, `reconcile-orders` (auto-settlement single-file payout queue + native-vs-escrow split), `site-check` (12-endpoint probe), `ESCROW_TITLE_RESERVED` -> `ALREADY_LISTED` smart recovery, and friendly schema aliases/hints.
- **Pipelined Batch Engine (`bin/poa_batch.py`):** `buy-many` (root domains), **`buy-fixed-many`** (open fixed-price listings), `split`, `fund-escrow` (shortfall-only + auto-detect), and `bid-many`.
- **Zero-LLM Market Ops & Ladders (`bin/poa_market_ops.py`):** `market-dump`, `inventory`, `bid-wave`, `list-many`, `open-many`, `reprice-many`, `cancel-many`, `list-sub-many`, `reladder`, **`ladder`** (rotating multi-account auction ladder with `--run-once` for `systemd` timers), `bidwatch`, **`escrow-report`**, **`holdings-summary`**, and **`profile-set`**.
- **Button-Only Safety Gate (`bin/poa_confirm.py`):** Single-use HMAC `pdt1_...` tokens bound to exact `{op, wallet, target, amount_micros, params_sha256}`. With `~/.poa-domains/require_button_confirm`, `--dry-run` redacts raw tokens from stdout, locks `--no-stage`, auto-sends inline Telegram buttons (`pda:confirm:*`), and auto-pops consumed entries from `pending_actions/`.
- **Inline Telegram Plugin (`hermes_plugin/poa-domains-inline/`):** Zero-LLM `pda:*` callback execution with live status/ETA updates, concurrency locks, and `poa_jobs.py` progress cards.
- **CI/CD & Upstream Sync:** `.github/workflows/ci.yml` verifies shell syntax, `py_compile`, full unit tests, and zero-leak secret scanning on every push; `.github/workflows/upstream-poa-domains-sync.yml` keeps `skills/poa-domains/references/UPSTREAM_PROTOCOL.md` synced with `maximusmaximus/poa-domains`.
- **Tuned Agent Config (`config/config.template.yaml`):** `max_turns: 40`, `reasoning_effort: low`, `task_completion_guidance: true`, and uncensored Venice.ai routing.

## Quick Start

```bash
git clone https://github.com/maximusmaximus/poa-domains-agent-kit.git ~/poa-domains-agent
cd ~/poa-domains-agent

# 1. Install dependencies & configure your own secrets (never commit .env!)
python3 -m pip install cryptography
bash bin/poa_agent_setup.sh --install --venice-key "<YOUR_VENICE_API_KEY>"
bash bin/poa_agent_setup.sh --set-telegram-token "<YOUR_BOTFATHER_TOKEN>"

# 2. Set your Telegram chat ID in ~/.hermes/profiles/poa-domains/.env
echo "TELEGRAM_HOME_CHANNEL=<YOUR_TELEGRAM_CHAT_ID>" >> ~/.hermes/profiles/poa-domains/.env
echo "TELEGRAM_ALLOWED_USERS=<YOUR_TELEGRAM_CHAT_ID>" >> ~/.hermes/profiles/poa-domains/.env

# 3. Enable button-only approval enforcement (recommended for production)
mkdir -p ~/.poa-domains && touch ~/.poa-domains/require_button_confirm && chmod 600 ~/.poa-domains/require_button_confirm

# 4. Optional: enable silent 20-min systemd ladder timer
systemctl --user enable --now poa-domains-autoupdate.timer poa-domains-upstream-sync.timer poa-tx-watch.timer

# 5. Verify installation
python3 tests/secret_scan.py .
python3 -m unittest discover -s tests
bash bin/poa_agent_setup.sh --status
```

## Key Commands

```bash
# Site health & order reconciliation (native vs escrow + payout queue)
python3 bin/poa_domains_cli.py site-check --card
python3 bin/poa_domains_cli.py reconcile-orders --card --notify

# Parallel escrow & holdings reports
python3 bin/poa_market_ops.py escrow-report --all --card
python3 bin/poa_market_ops.py holdings-summary --all --card

# Bulk fixed-price buys & multi-account auction ladder (inline button approval)
python3 bin/poa_batch.py buy-fixed-many --listings-file /tmp/listings.json --max-poa 5000 --dry-run --notify
python3 bin/poa_market_ops.py ladder --names "lot1,lot2" --accounts "w1,w2,w3" --base 100 --step 1.20 --max-mult 2.0 --max-poa 2000 --dry-run --notify
```

## License

MIT — see [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
