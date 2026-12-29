---
name: poa-domains
description: "Operate poadomains.link (synced with PRs #211-#338 + live UPSTREAM_PROTOCOL.md): check/quote names & emoji, poll /v1/activity, list/buy domains, subdomains & *.coupon resales (50 POA floor + redeem-coupon), buy-new, buy-sub, reprice, sign-command, bid/auction, surface registryCode preflight diagnostics, idempotent --wait-hold retries, profiles/avatars, public account lookup, primary name, Terms, and Cart v2."
---

# `poa-domains` — Complete `poadomains.link` Operator Skill

> For 1-command low-inference bulk playbooks, load **`poa-bulk-buy`**, **`poa-bulk-sell-reprice`**, **`poa-auction-ops`**, or **`poa-full-site`** (`poa_market_ops.py`).

Use `/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py` for ALL `poadomains.link` reads, local signing, and writes (NEVER write `/tmp/*.py` workarounds).

## 1. Fast Read-Only Commands (Add `--card` for Clean Mobile-Ready Summaries!)

```bash
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py portfolio --card                  # Unified Native + Escrow balances across ALL wallets (clean grouped card!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py status --card                     # Live checkout status, limits, 100 POA floor & active job ETA
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py check --name <name_or_emoji>      # Availability, reserved check, emoji conflicts & quote
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py market --phase live --limit 12 --card # Compact live auctions & listings (--phase queued --max-price 500)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py subnames --open-only --card       # Open subdomain listings (parentDeedId & ownerVersion; add --parent <root>)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py activity --limit 10 --card        # Public /v1/activity poll feed (category: all|domain|market|other)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py owner --all --card                # All held domains & primary names across ALL vaulted wallets
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py escrow-account --all --card       # Escrow available/locked/refund balances across ALL vaulted wallets (signed /account also supports payer-scoped order lookup)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py profile --name <domain>           # Public domain profile (v1)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py receipt --id <intentId>           # Poll committed receipt
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py journal-list                      # Audit durably journaled signed packets
```

## 2. Current Protocol Rules (PRs #211–#338 + Auto-Synced `references/UPSTREAM_PROTOCOL.md`)

- **Minimum Listing Floors (`ESCROW_RESERVE`):** Standard `list`, `open`, and `list-sub` enforce `>= 100.000000 POA`; **`*.coupon` resale listings/auctions** allow **`>= 50.000000 POA`** (checked locally before signing). New root names: `100 POA` common / `1,000 POA` premium.
- **Coupons (`redeem-coupon` / `redeemCoupon`):** Redeem an owned `*.coupon` subdomain for any available standard root domain via `poa_domains_cli.py redeem-coupon --wallet <alias> --coupon <name.coupon> --target <root> --dry-run --notify`.
- **Public Account Lookup (`lookup_account` MCP tool / `poa://accounts/{query}`):** Accepts `{query}` or `{queries}` (1–50) and returns identity-standard records (authoritative owner, primary name, uppercase label or shortened address, avatar links + monogram fallback, names/domainCount); pass `includeNames:false` to skip name lists.
- **Live Protocol Sync:** Check `skills/poa-domains/references/UPSTREAM_PROTOCOL.md` (kept fresh automatically by `poa_self_update.py`) whenever checking for newly added upstream actions, MCP tools, or error codes.
- **Leaderboard & Prize Pools (PRs #327–#338):** Standalone leaderboard, site-wide categories, and daily/weekly prize pools are live; `/v1/escrow/market` now paginates and formats raw escrow micros as decimal POA. **1-step direct memo (preferred when `depositsEnabled: true`):** send `>= 10.000000 POA` to `depositAddress` with memo `prize:<daily|weekly>[:<buyers|sellers|combined>[:<category>[:<split|1|2|3>[:<label>]]]]` (max `160` bytes) — no `prize-intent`/`prize-detect` signature required; K=5 peer-final or checkpoint-anchored transfers auto-credit via unsigned `GET /v1/prize-pools/check?txid=<txid>` or `GET /v1/prize-pools/intent?id=<intentId>&txid=<txid>` (both `no-store`). `command.expires` is Unix **milliseconds**; unconfigured pools return `disabledReason` and `409 PRIZE_POOL_NOT_CONFIGURED`. Treat new prize-pool/leaderboard error codes as documented in `UPSTREAM_PROTOCOL.md`.
- **Auction Market Paging (`GET /v1/escrow/market` / MCP `list_poa_auctions`):** Supports `name`, `status`, `kind`, `phase`, `tier`, `minPrice`/`maxPrice`, `closesBefore`, `since`, `sort` (`closes`|`price`|`created`), `order`, `limit` 1–100, and opaque `cursor`; pass `nextCursor` unchanged with the same `sort`/`order`, and reuse `sequence` as `since` for delta polls. Invalid cursors or inverted price bounds return `PAGE_CURSOR` or `ESCROW_AMOUNT`.
- **`list` vs `list-sub` (CRITICAL):**
  - `list {"name":"<domain_or_sub>","price":"800.000000"}` / `open {"name":"<domain_or_sub>","reserve":"150.000000"}` -> resell or auction **ANY domain OR subdomain** (`label.parent`) you own!
  - `list-sub {"parent":"<root>","price":"100.000000"}` -> **root-domain owner ONLY** to open minting of *new* subdomains under that root. Stop with `cancel-sub {"listing":"<64hex>"}` (current root owner can clear stale listings after root transfer; `cancel-sub` works even during network holds).
- **Subdomain Minting (`buy-sub`):** `poa_domains_cli.py buy-sub` reads `parentDeedId` + `ownerVersion` from `/v1/escrow/subnames`, passes `parentId=parentDeedId` to `build_metadata_witness`, signs `issueSubname` (`maxTotal:"0"`, `maxNetworkFee:"0"`), and posts `escrow buy-sub` with `95s` timeout.
- **Escrow Preflight `registryCode`:** Preflight failures now return `registryCode` + `message` alongside `code` (e.g. `ESCROW_SUB_NOT_READY:METADATA_BINDING`, `ESCROW_ISSUE_NOT_READY:BAD_NONCE`). Report `code:registryCode` succinctly.
- **Exact-Bytes Hold Retry (`--wait-hold <sec>`):** All escrow write commands support `--wait-hold 600` to automatically repost the exact same signed bytes every `25s` on transient `ESCROW_NETWORK_HELD`, `ESCROW_STALE`, `ESCROW_NODE_HTTP`, or HTTP `502/503/504` (zero new key, zero nonce burn). On deterministic protocol pin drift (`ESCROW_PROTOCOL_CHANGED` / `ESCROW_NODE_CHAIN`), CLI and `poa_batch.py` **fail fast immediately** with `retryable_by_wait: false` and live `pin_drift` hashes instead of retrying across wallets — wait for the `poadomains.link` Worker pin redeploy.
- **Automatic Settlement & Single-File Payout Queue (`instantSettlement: true`):** Fixed-price `buy` and closed won auctions pay seller + 2.5% fee **1 outgoing tx at a time until `FINAL`** (`SETTLING / PAYING`, `autoSettle: true`). Large queues (e.g. 200+ orders) drain slowly — **DO NOT** run manual `escrow-cmd --action settle`, spawn scratch loops (`sell_watch.py`), or quote stale memory counts. Always run `poa_domains_cli.py reconcile-orders --card --notify` (add `--save-ids` to persist `name -> id`) to inspect live settling counts, oldest age, `needs_manual_settle`, and **native vs escrow balances** (remember: native `split`/`transfer` NEVER credits escrow — use `fund-escrow`!).
- **Button-Only Confirm Gate (`POA_REQUIRE_BUTTON_CONFIRM`):** When enabled via env or `~/.poa-domains/require_button_confirm`, `--dry-run` omits raw `confirm_token` from stdout once staged on disk (`confirm_token_redacted`). Always run `--dry-run --notify` so `pda:confirm:*` inline buttons appear, and **STOP** for the user tap — never self-confirm tokens.
- **Full Site Smoke Check:** Run `poa_domains_cli.py site-check --card` (or `--notify`) to verify all 12 key `poadomains.link` endpoints (`capabilities`, `escrow`, `market live/queued/closed`, `subnames`, `activity`, `stats`, `prize-pools`, `time`, `terms`, `resolve`) in parallel.

## 3. Core Write Workflows (ALWAYS `--dry-run --notify` -> User Button -> `--confirm <token> --notify`)

```bash
# 1. Buy available root domain (after intent -> transfer from exact same poa1 -> detect on PEER_FINAL)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py buy-new --wallet <alias> --name <domain> --wait-hold 600 --dry-run --notify

# 2. Mint subdomain under an open subname listing (resolves parentDeedId/ownerVersion & binds parentId witness automatically)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py buy-sub --wallet <alias> --name <label.parent> --wait-hold 600 --dry-run --notify

# 3. Sign (and optionally submit) a user-pasted web-UI escrow command JSON (auto-matches wallet from command.actor!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py sign-command --file /tmp/cmd.json --submit --wait-hold 600 --dry-run --notify

# 4. Change price of an open listing in 1 step (cancels old listing + relists >= 100 POA; use --kind sub for list-sub)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py reprice --wallet <alias> --name <domain_or_sub> --price 800 --wait-hold 600 --dry-run --notify

# 5. Any escrow command (exact docs/ESCROW.md schemas: bid/buy={"auction","amount"}, cancel={"auction"}, cancel-sub={"listing"}, withdraw={"amount"})
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py escrow-cmd --wallet <alias> --action bid --params-json '{"auction":"<id>","amount":"110.000001"}' --wait-hold 600 --dry-run --notify

# 6. Title, Profile, Avatar, Primary Name, Coupons, Terms & Cart v2
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py upload-avatar --file /path/to/avatar.png --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py set-profile --wallet <alias> --name <domain> --bio-file /tmp/bio.mdx --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py title --wallet <alias> --action <setPrimaryName|setMetadata|setRecords|transfer|redeemCoupon> --params-json '<json>' --dry-run --notify  # or --params-file /tmp/params.json (or - for stdin)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py redeem-coupon --wallet <alias> --coupon <name.coupon> --target <root> --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py agree-terms --wallet <alias> --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_domains_cli.py cart-validate --file /tmp/cart.json
```

## 4. Plain-Language Reporting & Inline Approval Discipline
- Reply in **1–3 short plain-English lines** — ZERO technical jargon (`BROADCAST_UNKNOWN`, `NETWORK_HELD`, `sequence`, `checkpoint`, `readiness probe`, `nonce guard`, or raw hex ids) unless the user explicitly asks `"details"` or `"why"`.
- For **any spend, buy, bid, or escrow move over 1,000 POA** (or any question about moving funds), run `--dry-run` (without `--notify`) and ALWAYS call the native **`clarify`** tool so **inline buttons** appear directly on your message before calling `--confirm`.
- If a write is still confirming (`status: "UNKNOWN"`), exact signed bytes are saved automatically — tell the user simply: `"⏳ Order is still confirming on the network — don't resend, I'm tracking it."` Never generate a new key or nonce.
- **Unified Live Progress & ETA:** Run `poa_jobs.py status --card` (or `--edit-card` for in-place `job-running` buttons) whenever asked `"what's happening?"` or `"how much time left?"`. Never send dead plain-text questions — use `poa_notify.py inline <confirm-batch|job-partial-ready|job-paused|job-interrupted|job-failed>` or `ask-inline`.
- **Error Resolution (`references/ERROR_RESOLUTION.md`):** Load this matrix on ANY CLI/button/escrow failure — take 1 clean fix and stop early before hitting tool-call limits (`detect` requires BOTH `intent` and `txid`; `ESCROW_PROTOCOL_CHANGED` fails fast without retries; `confirm_token_redacted` / `token=no` is normal button-only gating; `BROADCAST_UNKNOWN` means wait/track, never resend).
