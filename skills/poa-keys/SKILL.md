---
name: poa-keys
description: "Generate, import, vault, inspect, and operate self-custody Proof of Agent (PoA) Ed25519 keys 100% compatible with https://maximusmaximus.github.io/poa-keygen/ (wallet.json v1) and minepoa.com/client/poa.mjs: live balance checks, native POA transfers & sweeps, admission PoW info, and domain-separated ownership proofs."
---

# `poa-keys` — Self-Custody PoA Key Manager (`poa-keygen` Compatible)

Use `/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py` for all self-custody PoA Ed25519 wallet and native transfer operations (NEVER `$HOME` or `cd &&`).

## Key Format Parity (`poa-keygen` v1)
- 32-byte CSPRNG Ed25519 seed (`secrets.token_bytes(32)`), generated **100% offline**.
- `privkey` = Base58(32-byte seed) | `pubkey` = Base58(32-byte public key) | `address` = `poa1` + `pubkey`.
- Saved in `~/.poa-domains/wallets/<alias>.json` with `chmod 0600` (directory `0700`) matching the exact `wallet.json` schema downloaded from `https://maximusmaximus.github.io/poa-keygen/`.

## Core Commands

```bash
# 1. Generate a new offline keypair (zero network calls)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py generate --alias trading --tag "poadomains" --default --notify

# 2. Import an existing wallet.json or Base58 privkey safely (NEVER pass privkey on CLI argv!)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py import --alias vault1 --file /path/to/wallet.json --notify
# Or write user-provided key to a 0600 temp file, import, and delete temp file immediately:
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py import --alias vault1 --privkey-file /tmp/.tmp_poa_key --notify && rm -f /tmp/.tmp_poa_key

# 3. Inspect wallets, dual-clock balances, checkpoint clock & watched txs (read-only)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py list
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py list --with-balances
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py balance --all --card
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py balance --alias trading
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py balance --address poa1...
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py checkpoint-health
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py tx-status --txid <64hex>
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py watch-list
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py set-default --alias trading
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py rename --old temp1 --new cold-vault

# 4. Native PoA mainnet transfer / escrow funding / wallet-to-wallet sweep
# ALWAYS dry-run first. For ANY transfer question OR any send > 1,000 POA, call the native `clarify` tool so inline buttons appear on your message BEFORE proceeding (offers a 0.1 POA test send option too)!
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py transfer --from trading --to <poa1_or_alias> --amount 100.000000 --memo "poadomains:<intent>" --dry-run
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py transfer --from trading --to <poa1_or_alias> --amount 100.000000 --memo "poadomains:<intent>" --confirm <pdt1_...> --notify

# 5. Domain-separated ownership proof (refuses blind-signing protocol payloads)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py sign-proof --alias trading --message "I own this address for verification 2026-11-28" --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py verify-proof --file /path/to/proof.json

# 6. Check current minepoa.com admission PoW requirement
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py join-pow

# 7. Sensitive lifecycle actions (ALWAYS double-gated with confirm-key buttons)
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py delete --alias old-wallet --dry-run --notify
/home/poa-user/.hermes/hermes-agent/venv/bin/python /home/poa-user/poa-domains-agent/bin/poa_keys.py export-secret --alias trading --dry-run --notify   # ONLY if user explicitly typed "EXPORT KEY <alias>"
```

## Non-Negotiable Key Safety & Brevity Rules
1. **NEVER** echo or paste `privkey` or `pk_...` into chat unless the user explicitly types `EXPORT KEY <alias>` AND approves via the `🔑 Approve Key Sign` button.
2. **NEVER** pass a private key as a command-line argument; use `--file`, `--privkey-file` (0600, immediately deleted), or `--privkey-stdin`.
3. **Plain-Language Confirmation Tracking & ETA:** Broadcasts never block chat. Run `poa_jobs.py status --card` to show confirming transfers and estimated time left; tell the user simply: `"⏳ Transfer is still confirming (~2m) — don't resend, I'm tracking it automatically."` Never print `BROADCAST_UNKNOWN`, `nonce guard`, or raw hex ids unless asked.
4. **Inline Buttons Over 1,000 POA & Staged Approvals:** For ANY transfer question or any transfer/sweep **over 1,000 POA**, run `--dry-run` (without `--notify`) and ALWAYS use the native **`clarify`** tool or `poa_notify.py inline confirm-large-spend` so clickable inline buttons (`✅ Approve Full Send`, `🧪 0.1 POA Test First`, `❌ Cancel`) appear directly on your message before proceeding. Under/equal to 1,000 POA uses `confirm-spend` inline buttons.
5. **Terse Replies:** Keep balance and transfer updates to 1–3 plain-English lines. Pass `--notify` on confirmed transfers, sweeps, imports, exports, and deletes.
