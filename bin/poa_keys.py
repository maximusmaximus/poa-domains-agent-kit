#!/usr/bin/env python3
"""
poa_keys.py — Self-Custody Proof of Agent (PoA) Key Vault & Native Key Operations.

100% compatible with https://maximusmaximus.github.io/poa-keygen/ (wallet.json v1)
and the official minepoa.com/client/poa.mjs client.

Security & UX guarantees:
- Offline Ed25519 keygen (zero network calls during generation).
- Vault stored in ~/.poa-domains/wallets/<alias>.json with 0600 file perms & 0700 dir.
- Private keys NEVER accepted on CLI argv and NEVER printed unless explicit --export-secret
  with a single-use HMAC confirm token.
- Native POA transfers require --dry-run -> HMAC confirm token -> --confirm <token>,
  durably journal exact signed bytes before network I/O, and emit Telegram Process Started /
  Completed / Failed alerts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import (
    canonical_binding,
    get_state_dir,
    mint_token,
    public_confirm_fields,
    should_auto_notify_dry_run,
    stage_pending_action,
    verify_and_consume,
)
from poa_crypto import (
    CHAIN_ID,
    CryptoError,
    format_micros_to_poa,
    generate_poa_wallet,
    parse_poa_to_micros,
    redact_secrets,
    sign_native_transfer,
    sign_ownership_proof,
    validate_poa_address,
    verify_ownership_proof,
    verify_wallet_dict,
    wallet_from_privkey_b58,
)
from poa_http import (
    format_poa_compact,
    format_poa_human,
    format_wallet_groups,
    http_request_json,
    short_id,
)
from poa_notify import (
    notify_process_completed,
    notify_process_failed,
    notify_process_in_flight,
    notify_process_started,
    send_preset,
)
from poa_tx_guard import (
    DEFAULT_QUORUM_K,
    POA_DOMAINS_ORIGIN,
    STATE_BROADCAST_UNKNOWN,
    STATE_CHECKPOINT_COVERED,
    STATE_INCLUDED_OPEN_WINDOW,
    STATE_PEER_FINAL,
    STATE_REJECTED_DEFINITIVE,
    STATE_SIGNED_LOCAL,
    classify_tx_state,
    compute_effective_balance,
    enqueue_tx_watch,
    extract_bad_nonce_expected,
    fetch_receipt_guarded,
    find_active_duplicate_transfer,
    has_recent_local_nonce,
    http_get_json_with_headers,
    inspect_checkpoint_health,
    is_do_not_resend,
    load_native_journal_entries,
    load_watch_queue,
    local_journal_next_nonce,
    verify_escrow_deposit_binding,
)

MINEPOA_BASE = os.environ.get("POA_BASE_URL", "https://minepoa.com").rstrip("/")
POASCAN_BASE = os.environ.get("POASCAN_BASE_URL", "https://poascan.io").rstrip("/")
PROBE_THRESHOLD_POA = os.environ.get("POA_PROBE_THRESHOLD_POA", "1000")
ALIAS_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")


def wallets_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "wallets"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def index_path(state_dir: Optional[Path] = None) -> Path:
    return wallets_dir(state_dir) / "index.json"


def tx_journal_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "journal" / "native"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _load_index(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = index_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("wallets"), dict):
                return d
        except Exception:
            pass
    return {"default": None, "wallets": {}}


def _save_index(idx: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    p = index_path(state_dir)
    tmp = p.parent / f".idx_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(idx, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass


def _validate_alias(alias: str) -> str:
    a = (alias or "").strip()
    if not ALIAS_RE.match(a) or a.lower() == "index":
        raise ValueError("Wallet alias must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$ and not be 'index'")
    return a


def _wallet_file(alias: str, state_dir: Optional[Path] = None) -> Path:
    return wallets_dir(state_dir) / f"{_validate_alias(alias)}.json"


def load_wallet(alias: Optional[str] = None, state_dir: Optional[Path] = None) -> Tuple[str, Dict[str, Any]]:
    """Load wallet dict (including privkey) by alias or default alias."""
    idx = _load_index(state_dir)
    chosen = alias or idx.get("default")
    if not chosen:
        raise ValueError("No wallet specified and no default wallet set. Run `poa_keys.py list` or `generate`.")
    wf = _wallet_file(chosen, state_dir)
    if not wf.exists():
        raise FileNotFoundError(f"Wallet '{chosen}' not found in vault.")
    raw = json.loads(wf.read_text(encoding="utf-8"))
    verified = verify_wallet_dict(raw)
    return chosen, verified


def load_wallet_by_address(address: str, state_dir: Optional[Path] = None) -> Tuple[str, Dict[str, Any]]:
    """Resolve and load a vaulted wallet matching an exact `poa1...` address."""
    target = (address or "").strip()
    if not target:
        raise ValueError("Address is required to resolve wallet.")
    idx = _load_index(state_dir)
    for alias, meta in (idx.get("wallets") or {}).items():
        if isinstance(meta, dict) and meta.get("address") == target:
            return load_wallet(alias, state_dir=state_dir)
    # Fallback scan in case index missed a file
    for wf in sorted(wallets_dir(state_dir).glob("*.json")):
        if wf.stem == "index" or wf.name.startswith("."):
            continue
        try:
            raw = json.loads(wf.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("address") == target:
                return wf.stem, verify_wallet_dict(raw)
        except Exception:
            continue
    raise FileNotFoundError(f"No vaulted wallet found for address {target}.")


def save_wallet(
    alias: str,
    wallet: Dict[str, Any],
    *,
    tag: str = "",
    make_default: bool = False,
    overwrite: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    alias = _validate_alias(alias)
    verified = verify_wallet_dict(wallet)
    wf = _wallet_file(alias, state_dir)
    if wf.exists() and not overwrite:
        raise FileExistsError(f"Wallet alias '{alias}' already exists. Choose another alias.")
    tmp = wf.parent / f".w_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(verified, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, wf)
    try:
        os.chmod(wf, 0o600)
    except Exception:
        pass

    idx = _load_index(state_dir)
    idx["wallets"][alias] = {
        "alias": alias,
        "address": verified["address"],
        "pubkey": verified["pubkey"],
        "created": verified["created"],
        "tag": tag,
        "path": str(wf),
    }
    if make_default or not idx.get("default"):
        idx["default"] = alias
    _save_index(idx, state_dir)
    return {
        "alias": alias,
        "address": verified["address"],
        "pubkey": verified["pubkey"],
        "created": verified["created"],
        "tag": tag,
        "is_default": idx.get("default") == alias,
        "wallet_file": str(wf),
    }


def resolve_address_or_alias(target: str, state_dir: Optional[Path] = None) -> Tuple[str, str]:
    """Return `(poa1_address, label)` from either a `poa1...` address or vault alias."""
    t = target.strip()
    if t.startswith("poa1"):
        return validate_poa_address(t), t
    idx = _load_index(state_dir)
    meta = idx.get("wallets", {}).get(t)
    if not meta:
        raise ValueError(f"Unknown wallet alias or invalid poa1 address: {target!r}")
    return validate_poa_address(meta["address"]), f"{t} ({meta['address']})"


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 12,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any]:
    code, parsed, _ = http_request_json(method, url, body=body, headers=headers, timeout=float(timeout))
    return code, parsed


def fetch_address_state(
    address: str,
    *,
    include_checkpoint_health: bool = False,
    journal_entries: Optional[List[Dict[str, Any]]] = None,
    checkpoint_cutoff_ts: Optional[int] = None,
    k_quorum: Optional[int] = None,
    compact: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Fast dual-clock live balance & tx lookup mirroring poa-keygen/check.html.
    Accepts pre-loaded `journal_entries` & `checkpoint_cutoff_ts` so multi-wallet sweeps
    avoid redundant disk reads and never double-count checkpointed transfers.
    """
    addr = validate_poa_address(address)
    j_entries = journal_entries if journal_entries is not None else load_native_journal_entries(state_dir)
    cp_health = inspect_checkpoint_health(state_dir=state_dir) if include_checkpoint_health else None
    eff_k = int(k_quorum or (cp_health or {}).get("quorum_k") or DEFAULT_QUORUM_K)
    eff_cutoff = checkpoint_cutoff_ts if checkpoint_cutoff_ts is not None else (cp_health or {}).get("checkpoint_cutoff_ts")

    for path in (f"/api/explorer/address/{addr}", f"/chain/{CHAIN_ID}/api/explorer/address/{addr}"):
        code, data = _http_json(f"{MINEPOA_BASE}{path}", timeout=12)
        if code == 200 and isinstance(data, dict) and data.get("address") == addr:
            txs = data.get("txs") if isinstance(data.get("txs"), list) else []
            dual = compute_effective_balance(
                addr,
                data,
                k_quorum=eff_k,
                journal_entries=j_entries,
                checkpoint_cutoff_ts=eff_cutoff,
                state_dir=state_dir,
            )
            lag_note = None
            if (
                dual["open_window_final_in_micros"] > 0
                or dual["open_window_final_out_micros"] > 0
                or dual["open_window_pending_in_micros"] > 0
                or dual["open_window_pending_out_micros"] > 0
                or dual["local_unseen_out_micros"] > 0
            ):
                lag_note = (
                    f"Snapshot h{dual['checkpoint_height']} trails tip: "
                    f"+{format_poa_human(dual['open_window_final_in_poa'])} final in, "
                    f"-{format_poa_human(dual['open_window_final_out_poa'])} final out, "
                    f"-{format_poa_human(dual['open_window_pending_out_poa'])} pending out, "
                    f"-{format_poa_human(dual['local_unseen_out_poa'])} local unseen out."
                )
            out: Dict[str, Any] = {
                "ok": True,
                "source": "minepoa.com",
                "address": addr,
                "balance": dual["checkpointed_poa"],
                "checkpointed_poa": dual["checkpointed_poa"],
                "checkpoint_height": dual["checkpoint_height"],
                "spendable": dual["effective_spendable_poa"],
                "effective_spendable_poa": dual["effective_spendable_poa"],
                "effective_spendable_micros": dual["effective_spendable_micros"],
                "open_window_final_in_poa": dual["open_window_final_in_poa"],
                "open_window_final_out_poa": dual["open_window_final_out_poa"],
                "open_window_pending_in_poa": dual["open_window_pending_in_poa"],
                "open_window_pending_out_poa": dual["open_window_pending_out_poa"],
                "local_unseen_out_poa": dual["local_unseen_out_poa"],
                "ready_for_escrow_detect": dual["ready_for_escrow_detect"],
                "tx_count": len(txs),
                "raw_txs": txs,
            }
            if not compact:
                out["local_unseen_txids"] = dual["local_unseen_txids"]
                out["open_window_tx_count"] = dual["open_window_tx_count"]
                out["open_window_txs"] = dual["open_window_txs"]
                out["locked"] = data.get("locked", "0.000000")
                out["established"] = data.get("established")
                out["balance_as_of"] = data.get("balance_as_of")
                out["recent_txs"] = [
                    {
                        "id": t.get("id"),
                        "type": t.get("type"),
                        "from": t.get("from_addr"),
                        "to": t.get("to_addr"),
                        "amount": t.get("amount"),
                        "memo": t.get("memo"),
                        "ts": t.get("ts"),
                        "height": t.get("height"),
                        "atts": t.get("atts"),
                        "final": t.get("final"),
                    }
                    for t in txs[:8]
                ]
            if lag_note:
                out["snapshot_lag_note"] = lag_note
            if cp_health is not None:
                out["checkpoint_health"] = cp_health
            return out

    dual_empty = compute_effective_balance(
        addr,
        {"balance": "0.000000", "txs": []},
        k_quorum=eff_k,
        journal_entries=j_entries,
        checkpoint_cutoff_ts=eff_cutoff,
        state_dir=state_dir,
    )
    empty_out: Dict[str, Any] = {
        "ok": True,
        "source": "minepoa.com",
        "address": addr,
        "balance": "0.000000",
        "checkpointed_poa": "0.000000",
        "checkpoint_height": None,
        "spendable": dual_empty["effective_spendable_poa"],
        "effective_spendable_poa": dual_empty["effective_spendable_poa"],
        "effective_spendable_micros": dual_empty["effective_spendable_micros"],
        "open_window_final_in_poa": "0.000000",
        "open_window_final_out_poa": "0.000000",
        "open_window_pending_in_poa": "0.000000",
        "open_window_pending_out_poa": "0.000000",
        "local_unseen_out_poa": dual_empty["local_unseen_out_poa"],
        "ready_for_escrow_detect": [],
        "on_ledger": False,
        "tx_count": 0,
        "raw_txs": [],
    }
    if not compact:
        empty_out["local_unseen_txids"] = dual_empty["local_unseen_txids"]
        empty_out["open_window_tx_count"] = 0
        empty_out["open_window_txs"] = []
        empty_out["locked"] = "0.000000"
        empty_out["note"] = "Address not yet seen on ledger (fresh offline key or 0 transactions)."
        empty_out["recent_txs"] = []
    if cp_health is not None:
        empty_out["checkpoint_health"] = cp_health
    return empty_out


def fetch_transfer_context(from_address: str, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """
    Fast parallel transfer context: derives safe next_nonce (receipt-first + local journal floor),
    2 finalized parents, checkpoint cutoff, and dual-clock effective spendable balance.
    """
    addr = validate_poa_address(from_address)
    j_entries = load_native_journal_entries(state_dir)

    def _fetch_txs_retry() -> Tuple[int, Any]:
        """Explorer list can be rate-limited (503 + retry_after_seconds) under load; retry briefly."""
        last: Tuple[int, Any] = (0, None)
        for attempt in range(4):
            c, p = _http_json(f"{MINEPOA_BASE}/api/explorer/txs", timeout=10)
            if c == 200 and isinstance(p, list) and p:
                return c, p
            last = (c, p)
            if attempt == 3:
                break
            wait = 6
            if isinstance(p, dict):
                ra = p.get("retry_after_seconds")
                if isinstance(ra, int) and 2 <= ra <= 25:
                    wait = ra
            time.sleep(wait)
        return last

    with ThreadPoolExecutor(max_workers=3) as ex:
        f_st = ex.submit(_http_json, f"{MINEPOA_BASE}/api/status", timeout=10)
        f_addr = ex.submit(fetch_address_state, addr, journal_entries=j_entries, state_dir=state_dir)
        f_txs = ex.submit(_fetch_txs_retry)
        code_s, status = f_st.result()
        addr_info = f_addr.result()
        c_list, tx_list = f_txs.result()

    if code_s != 200 or not isinstance(status, dict):
        raise RuntimeError(f"minepoa /api/status unavailable (HTTP {code_s})")
    cutoff = 0
    cp = status.get("checkpoint") or {}
    if isinstance(cp, dict):
        c_obj = cp.get("cutoff") or {}
        if isinstance(c_obj, dict) and isinstance(c_obj.get("ts"), int):
            cutoff = c_obj["ts"]
        elif isinstance(cp.get("cutoff_ts"), int):
            cutoff = cp["cutoff_ts"]

    txs = addr_info.get("raw_txs", [])
    local_floor = local_journal_next_nonce(addr, state_dir=state_dir)
    latest_out = next((t for t in txs if isinstance(t, dict) and t.get("from_addr") == addr), None)

    remote_next_nonce: Optional[int] = None
    nonce_source = "fresh_wallet"
    if latest_out and latest_out.get("id"):
        txid = latest_out["id"]
        rcpt = fetch_receipt_guarded(txid, state_dir=state_dir)
        if rcpt.get("ok") and isinstance((rcpt.get("receipt") or {}).get("next_nonce"), int):
            rn = int(rcpt["receipt"]["next_nonce"])
            if rn >= 1:
                remote_next_nonce = rn
                nonce_source = "receipt_api"

        if remote_next_nonce is None and not rcpt.get("throttled"):
            c_tx, tx_obj = _http_json(f"{MINEPOA_BASE}/api/explorer/tx/{txid}", timeout=10)
            if c_tx == 200 and isinstance(tx_obj, dict) and isinstance(tx_obj.get("body"), dict):
                last_nonce = tx_obj["body"].get("nonce")
                if isinstance(last_nonce, int) and last_nonce >= 1:
                    remote_next_nonce = last_nonce + 1
                    nonce_source = "explorer_tx"

        if remote_next_nonce is not None:
            next_nonce = max(remote_next_nonce, local_floor)
            if local_floor > remote_next_nonce:
                nonce_source = f"{nonce_source}+local_journal_floor"
        elif local_floor > 0:
            next_nonce = local_floor
            nonce_source = "local_journal_fallback_rest_degraded"
        else:
            raise RuntimeError(
                f"Could not derive safe nonce for latest outgoing tx {txid} "
                f"(receipt/explorer degraded and no local journal floor; refusing to guess nonce)."
            )
    else:
        next_nonce = max(1, local_floor)
        nonce_source = "local_journal_floor" if local_floor > 1 else "fresh_wallet"

    candidate_pool = tx_list if (c_list == 200 and isinstance(tx_list, list)) else txs
    if not isinstance(candidate_pool, list) or not candidate_pool:
        raise RuntimeError(f"Could not fetch recent txs for parent selection (HTTP {c_list})")
    parents: List[str] = []
    for final_only in (True, False):
        for t in candidate_pool[:20]:
            if not isinstance(t, dict):
                continue
            tid = t.get("id")
            if not isinstance(tid, str) or not re.match(r"^[0-9a-f]{64}$", tid) or tid in parents:
                continue
            if final_only and not (t.get("final") in (1, True)):
                continue
            parents.append(tid)
            if len(parents) == 2:
                break
        if len(parents) == 2:
            break
    if not parents:
        raise RuntimeError("No valid parent txids available from minepoa.com")
    ts = max(int(time.time()), cutoff + 1)
    return {
        "next_nonce": next_nonce,
        "nonce_source": nonce_source,
        "parents": parents,
        "cutoff": cutoff,
        "ts": ts,
        "checkpoint_height": addr_info.get("checkpoint_height"),
        "balance": addr_info.get("checkpointed_poa", "0.000000"),
        "checkpointed_poa": addr_info.get("checkpointed_poa", "0.000000"),
        "spendable": addr_info.get("effective_spendable_poa", "0.000000"),
        "effective_spendable_poa": addr_info.get("effective_spendable_poa", "0.000000"),
        "effective_spendable_micros": addr_info.get("effective_spendable_micros", 0),
        "open_window_final_in_poa": addr_info.get("open_window_final_in_poa", "0.000000"),
        "open_window_pending_out_poa": addr_info.get("open_window_pending_out_poa", "0.000000"),
        "local_unseen_out_poa": addr_info.get("local_unseen_out_poa", "0.000000"),
    }


def _journal_native_tx(txid: str, record: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    p = tx_journal_dir(state_dir) / f"{txid}.json"
    tmp = p.parent / f".j_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass
    return p


def broadcast_native_transfer(
    signed_body: Dict[str, Any],
    txid: str,
    *,
    wallet_alias: str = "",
    quiet_watch: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Persist signed packet BEFORE network I/O with 6-state lifecycle + DO_NOT_RESEND lock,
    POST to minepoa.com, and enqueue non-blocking background watcher on any non-rejected outcome.
    """
    now_s = int(time.time())
    record: Dict[str, Any] = {
        "txid": txid,
        "status": "UNKNOWN",
        "state": STATE_BROADCAST_UNKNOWN,
        "do_not_resend": True,
        "wallet_alias": wallet_alias,
        "created_at": now_s,
        "body": signed_body,
    }
    jpath = _journal_native_tx(txid, record, state_dir)

    def _enqueue(initial_state: str) -> None:
        enqueue_tx_watch(
            txid=txid,
            from_addr=str(signed_body.get("from", "")),
            to_addr=str(signed_body.get("to", "")),
            amount_poa=str(signed_body.get("amount", "0.000000")),
            memo=str(signed_body.get("memo") or ""),
            wallet_alias=wallet_alias,
            nonce=int(signed_body.get("nonce") or 0),
            initial_state=initial_state,
            quiet_watch=quiet_watch,
            state_dir=state_dir,
        )

    try:
        code, resp = _http_json(
            f"{MINEPOA_BASE}/chain/{CHAIN_ID}/api/submit",
            method="POST",
            body={"kind": "tx", "body": signed_body},
            timeout=15,
        )
        if 200 <= code < 300:
            record["status"] = "SUBMITTED"
            record["state"] = STATE_INCLUDED_OPEN_WINDOW
            record["do_not_resend"] = True
            record["http_status"] = code
            record["response"] = resp
            _journal_native_tx(txid, record, state_dir)
            _enqueue(STATE_INCLUDED_OPEN_WINDOW)
            return {
                "ok": True,
                "status": "SUBMITTED",
                "state": STATE_INCLUDED_OPEN_WINDOW,
                "do_not_resend": True,
                "watching_in_background": True,
                "txid": txid,
                "http_status": code,
                "response": resp,
                "journal": str(jpath),
            }
        if 400 <= code < 500:
            record["status"] = "REJECTED"
            record["state"] = STATE_REJECTED_DEFINITIVE
            record["do_not_resend"] = False
            record["http_status"] = code
            record["response"] = resp
            _journal_native_tx(txid, record, state_dir)
            return {
                "ok": False,
                "status": "REJECTED",
                "state": STATE_REJECTED_DEFINITIVE,
                "do_not_resend": False,
                "watching_in_background": False,
                "txid": txid,
                "http_status": code,
                "response": resp,
                "journal": str(jpath),
            }
        record["status"] = "UNKNOWN"
        record["state"] = STATE_BROADCAST_UNKNOWN
        record["do_not_resend"] = True
        record["http_status"] = code
        record["response"] = resp
        _journal_native_tx(txid, record, state_dir)
        _enqueue(STATE_BROADCAST_UNKNOWN)
        return {
            "ok": False,
            "status": "UNKNOWN",
            "state": STATE_BROADCAST_UNKNOWN,
            "do_not_resend": True,
            "watching_in_background": True,
            "txid": txid,
            "http_status": code,
            "response": resp,
            "journal": str(jpath),
        }
    except Exception as e:
        record["status"] = "UNKNOWN"
        record["state"] = STATE_BROADCAST_UNKNOWN
        record["do_not_resend"] = True
        record["error"] = redact_secrets(str(e))
        _journal_native_tx(txid, record, state_dir)
        _enqueue(STATE_BROADCAST_UNKNOWN)
        return {
            "ok": False,
            "status": "UNKNOWN",
            "state": STATE_BROADCAST_UNKNOWN,
            "do_not_resend": True,
            "watching_in_background": True,
            "txid": txid,
            "error": redact_secrets(str(e)),
            "journal": str(jpath),
        }


def cmd_generate(args: argparse.Namespace) -> int:
    wallet = generate_poa_wallet()
    meta = save_wallet(args.alias, wallet, tag=args.tag or "", make_default=args.default)
    print(json.dumps({"ok": True, "action": "generate", "offline": True, "wallet": meta}, indent=2))
    if args.notify:
        notify_process_completed(
            f"Generate POA Key ({meta['alias']})",
            summary=f"Address: {meta['address']} (saved 0600 offline; poa-keygen v1 format)",
            preset="keys",
        )
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    if args.file:
        raw = json.loads(Path(args.file).read_text(encoding="utf-8"))
        wallet = verify_wallet_dict(raw)
    elif args.privkey_file:
        p = Path(args.privkey_file)
        secret_text = p.read_text(encoding="utf-8").strip()
        if secret_text.startswith("{"):
            wallet = verify_wallet_dict(json.loads(secret_text))
        else:
            wallet = wallet_from_privkey_b58(secret_text)
    elif args.privkey_stdin:
        secret_text = sys.stdin.read().strip()
        if secret_text.startswith("{"):
            wallet = verify_wallet_dict(json.loads(secret_text))
        else:
            wallet = wallet_from_privkey_b58(secret_text)
    else:
        raise ValueError("Provide --file <wallet.json>, --privkey-file <0600-path>, or --privkey-stdin")
    meta = save_wallet(args.alias, wallet, tag=args.tag or "", make_default=args.default)
    print(json.dumps({"ok": True, "action": "import", "wallet": meta}, indent=2))
    if args.notify:
        notify_process_completed(
            f"Import POA Key ({meta['alias']})",
            summary=f"Address: {meta['address']} (verified & saved 0600)",
            preset="keys",
        )
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    idx = _load_index()
    default_alias = idx.get("default")
    items = sorted(idx.get("wallets", {}).items())
    if not args.with_balances:
        rows = [
            {
                "alias": alias,
                "address": meta.get("address"),
                "tag": meta.get("tag", ""),
                "created": meta.get("created"),
                "is_default": alias == default_alias,
            }
            for alias, meta in items
        ]
        print(json.dumps({"ok": True, "default": default_alias, "count": len(rows), "wallets": rows}, indent=2))
        return 0

    cp_health = inspect_checkpoint_health()
    j_entries = load_native_journal_entries()
    cutoff_ts = cp_health.get("checkpoint_cutoff_ts")
    k_quorum = cp_health.get("quorum_k")

    def _row(pair: Tuple[str, Dict[str, Any]]) -> Dict[str, Any]:
        alias, meta = pair
        st = fetch_address_state(
            meta["address"],
            include_checkpoint_health=False,
            journal_entries=j_entries,
            checkpoint_cutoff_ts=cutoff_ts,
            k_quorum=k_quorum,
            compact=True,
        )
        return {
            "alias": alias,
            "address": meta.get("address"),
            "tag": meta.get("tag", ""),
            "created": meta.get("created"),
            "is_default": alias == default_alias,
            "balance": st.get("balance", "0.000000"),
            "checkpointed_poa": st.get("checkpointed_poa", "0.000000"),
            "effective_spendable_poa": st.get("effective_spendable_poa", "0.000000"),
            "open_window_final_in_poa": st.get("open_window_final_in_poa", "0.000000"),
            "tx_count": st.get("tx_count", 0),
        }

    with ThreadPoolExecutor(max_workers=min(10, max(1, len(items)))) as ex:
        rows = list(ex.map(_row, items))
    print(json.dumps({"ok": True, "default": default_alias, "count": len(rows), "wallets": rows}, indent=2))
    return 0


def cmd_set_default(args: argparse.Namespace) -> int:
    idx = _load_index()
    if args.alias not in idx.get("wallets", {}):
        raise ValueError(f"Wallet '{args.alias}' not found.")
    idx["default"] = args.alias
    _save_index(idx)
    print(json.dumps({"ok": True, "default": args.alias, "address": idx["wallets"][args.alias]["address"]}, indent=2))
    return 0


def cmd_rename(args: argparse.Namespace) -> int:
    old = _validate_alias(args.old)
    new = _validate_alias(args.new)
    idx = _load_index()
    if old not in idx.get("wallets", {}):
        raise ValueError(f"Wallet '{old}' not found.")
    if new in idx.get("wallets", {}):
        raise FileExistsError(f"Wallet '{new}' already exists.")
    old_f = _wallet_file(old)
    new_f = _wallet_file(new)
    os.replace(old_f, new_f)
    meta = idx["wallets"].pop(old)
    meta["alias"] = new
    meta["path"] = str(new_f)
    idx["wallets"][new] = meta
    if idx.get("default") == old:
        idx["default"] = new
    _save_index(idx)
    print(json.dumps({"ok": True, "renamed": {"from": old, "to": new}, "address": meta["address"]}, indent=2))
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.alias)
    binding = canonical_binding(
        op="wallet_delete",
        wallet_alias=alias,
        actor=wallet["address"],
        target=alias,
        amount_micros=0,
        params={"action": "delete_wallet", "address": wallet["address"]},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"DELETE wallet '{alias}' ({wallet['address']})")
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "warning": "Deleting a wallet removes its local private key permanently. Ensure you have an offline backup.",
                    "alias": alias,
                    "address": wallet["address"],
                    "confirm_token": tok["confirm_token"],
                    "expires_at": tok["expires_at"],
                },
                indent=2,
            )
        )
        if args.notify:
            send_preset(
                "confirm-key",
                text=f"🗑️ Confirm Wallet Delete\n• Alias: {alias}\n• Address: {wallet['address']}\n• Warning: Local private key will be permanently deleted.\n• Token expires in {tok['ttl_s']}s",
            )
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    wf = _wallet_file(alias)
    if wf.exists():
        wf.unlink()
    idx = _load_index()
    idx["wallets"].pop(alias, None)
    if idx.get("default") == alias:
        idx["default"] = next(iter(idx["wallets"].keys()), None)
    _save_index(idx)
    print(json.dumps({"ok": True, "deleted": alias, "address": wallet["address"]}, indent=2))
    if args.notify:
        notify_process_completed(f"Delete Wallet ({alias})", summary=f"Removed {wallet['address']}", preset="keys")
    return 0


def cmd_export_secret(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.alias)
    binding = canonical_binding(
        op="wallet_export_secret",
        wallet_alias=alias,
        actor=wallet["address"],
        target=alias,
        amount_micros=0,
        params={"action": "export_secret", "address": wallet["address"]},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"EXPORT secret key for '{alias}' ({wallet['address']})")
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "warning": "SENSITIVE: Approving will output raw wallet.json private key. Delete chat message immediately after saving offline.",
                    "alias": alias,
                    "address": wallet["address"],
                    "confirm_token": tok["confirm_token"],
                    "expires_at": tok["expires_at"],
                },
                indent=2,
            )
        )
        if args.notify:
            send_preset(
                "confirm-key",
                text=f"🚨 Confirm Secret Key Export\n• Alias: {alias}\n• Address: {wallet['address']}\n• Warning: Exposes private key for offline backup.\n• Token expires in {tok['ttl_s']}s",
            )
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    print(json.dumps({"ok": True, "warning": "SAVE OFFLINE & DELETE MESSAGE IMMEDIATELY", "wallet": wallet}, indent=2))
    return 0


def cmd_balance(args: argparse.Namespace) -> int:
    if args.all:
        idx = _load_index()
        items = sorted(idx.get("wallets", {}).items())
        j_entries = load_native_journal_entries()
        cp_health = inspect_checkpoint_health()
        cutoff_ts = cp_health.get("checkpoint_cutoff_ts")
        k_quorum = cp_health.get("quorum_k")
        compact = not bool(getattr(args, "verbose", False))

        def _fetch_one(pair: Tuple[str, Dict[str, Any]]) -> Dict[str, Any]:
            alias, meta = pair
            st = fetch_address_state(
                meta["address"],
                include_checkpoint_health=False,
                journal_entries=j_entries,
                checkpoint_cutoff_ts=cutoff_ts,
                k_quorum=k_quorum,
                compact=compact,
            )
            if not st.get("ok"):
                time.sleep(0.5)
                st = fetch_address_state(
                    meta["address"],
                    include_checkpoint_health=False,
                    journal_entries=j_entries,
                    checkpoint_cutoff_ts=cutoff_ts,
                    k_quorum=k_quorum,
                    compact=compact,
                )
            st.pop("raw_txs", None)
            st["alias"] = alias
            return st

        with ThreadPoolExecutor(max_workers=min(8, max(1, len(items)))) as ex:
            results = list(ex.map(_fetch_one, items))

        total_cp_micros = 0
        total_eff_micros = 0
        unreadable = 0
        native_rows: List[Tuple[str, int]] = []
        for st in results:
            if not st.get("ok"):
                unreadable += 1
                continue
            try:
                cp_m = parse_poa_to_micros(str(st.get("checkpointed_poa", "0")), allow_zero=True)
                eff_m = int(st.get("effective_spendable_micros", 0))
                total_cp_micros += cp_m
                total_eff_micros += eff_m
                native_rows.append((str(st.get("alias") or ""), cp_m))
            except Exception:
                pass
        card_lines = [
            f"🪙 Native Balances ({len(results)} wallets)",
            f"• Total: {format_poa_compact(format_micros_to_poa(total_cp_micros))} POA",
        ]
        if abs(total_eff_micros - total_cp_micros) >= 1_000_000:
            card_lines.append(f"• Spendable now: {format_poa_compact(format_micros_to_poa(total_eff_micros))} POA")
        card_lines.extend(format_wallet_groups(native_rows, max_lines=10, dust_threshold_micros=10_000_000, show_empty=True))
        if unreadable:
            card_lines.append(f"⚠️ Partial read: {unreadable} wallet(s) timed out — retry for full total.")
        cp_age = cp_health.get("checkpoint_age_min")
        if cp_health.get("checkpoint_height") and cp_age is not None and float(cp_age) >= 40.0:
            card_lines.append(f"⏳ Snapshot h{cp_health.get('checkpoint_height')} is {int(round(float(cp_age)))}m old.")
        telegram_card = "\n".join(card_lines)
        if getattr(args, "card", False):
            print(telegram_card)
            return 0
        print(
            json.dumps(
                {
                    "ok": unreadable == 0,
                    "wallet_count": len(results),
                    "unreadable_count": unreadable,
                    "total_poa": format_micros_to_poa(total_cp_micros),
                    "total_checkpointed_poa": format_micros_to_poa(total_cp_micros),
                    "total_effective_spendable_poa": format_micros_to_poa(total_eff_micros),
                    "checkpoint_height": cp_health.get("checkpoint_height"),
                    "checkpoint_age_min": cp_health.get("checkpoint_age_min"),
                    "checkpoint_verdict": cp_health.get("verdict"),
                    "telegram_card": telegram_card,
                    "wallets": results,
                },
                indent=2,
            )
        )
        return 0
    if args.address:
        st = fetch_address_state(args.address, include_checkpoint_health=True)
    else:
        alias, wallet = load_wallet(args.alias)
        st = fetch_address_state(wallet["address"], include_checkpoint_health=True)
        st["alias"] = alias
    st.pop("raw_txs", None)
    print(json.dumps(st, indent=2))
    return 0


def _find_existing_tx_by_memo(from_addr: str, to_addr: str, amount_poa: str, memo: str) -> Optional[str]:
    if not memo:
        return None
    code, data, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{from_addr}", timeout=10)
    if code == 200 and isinstance(data, dict):
        for t in data.get("txs") or []:
            if (
                isinstance(t, dict)
                and t.get("from_addr") == from_addr
                and t.get("to_addr") == to_addr
                and str(t.get("amount") or "") == amount_poa
                and str(t.get("memo") or "") == memo
                and isinstance(t.get("id"), str)
            ):
                return t["id"]
    return None


def broadcast_transfer_with_nonce_heal(
    wallet: Dict[str, Any],
    alias: str,
    *,
    to_address: str,
    amount_poa: str,
    memo: str,
    nonce: int,
    cutoff: int,
    parents: List[str],
    quiet_watch: bool = False,
    max_heals: int = 2,
    state_dir: Optional[Path] = None,
) -> Tuple[Dict[str, Any], str, int]:
    """
    Sign & broadcast a native transfer; on definitive REJECTED `bad nonce X (expected Y)`,
    safely re-sign with server `expected` and fresh `ts` (with duplicate-memo & recent-local-slot guards).
    Never retries on `BROADCAST_UNKNOWN` / `UNKNOWN` timeouts or 5xx.
    """
    cur_nonce = max(1, int(nonce))
    ts = max(int(time.time()), int(cutoff) + 1)
    tried = {cur_nonce}
    heals = 0
    while True:
        signed, txid = sign_native_transfer(
            wallet["privkey"],
            to_address=to_address,
            amount_poa=amount_poa,
            nonce=cur_nonce,
            ts=ts,
            parents=parents,
            memo=memo,
        )
        res = broadcast_native_transfer(
            signed,
            txid,
            wallet_alias=alias,
            quiet_watch=quiet_watch,
        )
        res["nonce_used"] = cur_nonce
        if heals > 0:
            res["nonce_healed_from"] = int(nonce)
            res["nonce_heals"] = heals
        is_rejected = res.get("status") == "REJECTED" or res.get("state") == STATE_REJECTED_DEFINITIVE
        if not is_rejected or heals >= max(0, int(max_heals)):
            return res, txid, cur_nonce
        expected = extract_bad_nonce_expected(res.get("response"))
        if expected is None or expected == cur_nonce or expected in tried:
            return res, txid, cur_nonce
        if expected > cur_nonce and memo:
            existing = _find_existing_tx_by_memo(wallet["address"], to_address, amount_poa, memo)
            if existing:
                return (
                    {"ok": True, "status": "ALREADY_ON_CHAIN", "state": STATE_INCLUDED_OPEN_WINDOW, "txid": existing, "nonce_used": expected - 1},
                    existing,
                    expected - 1,
                )
        elif expected < cur_nonce and has_recent_local_nonce(wallet["address"], expected, max_age_s=120, state_dir=state_dir):
            return res, txid, cur_nonce
        cur_nonce = expected
        tried.add(cur_nonce)
        ts = max(int(time.time()), int(cutoff) + 1, ts + 1)
        heals += 1


def cmd_transfer(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.from_wallet)
    to_addr, to_label = resolve_address_or_alias(args.to)
    amt_micros = parse_poa_to_micros(args.amount, allow_zero=False)
    amt_str = format_micros_to_poa(amt_micros)
    memo = args.memo or ""

    # Pre-check 1: Enforce exact payer/destination/amount binding for poadomains:<intent> escrow deposits
    bind_ok, bind_msg = verify_escrow_deposit_binding(
        from_addr=wallet["address"],
        to_addr=to_addr,
        amount_poa=amt_str,
        memo=memo,
    )
    if not bind_ok:
        if args.notify:
            notify_process_failed(
                "Native POA Transfer",
                step="Escrow Deposit Binding Pre-Check",
                error_code="ESCROW_DEPOSIT_BINDING_PRECHECK",
                reason=bind_msg,
                safety_status="🛡️ 0 POA spent — blocked before signing.",
            )
        print(json.dumps({"ok": False, "code": "ESCROW_DEPOSIT_BINDING_PRECHECK", "error": bind_msg}, indent=2))
        return 2

    # Pre-check 2: Duplicate-send guard against any active DO_NOT_RESEND transfer
    if not getattr(args, "allow_duplicate", False):
        dup = find_active_duplicate_transfer(wallet["address"], to_addr, amt_micros, memo)
        if dup:
            msg = (
                f"Active DO_NOT_RESEND transfer already exists for {amt_str} POA -> {to_addr} "
                f"(txid={dup['txid']}, state={dup['state']}, nonce={dup['nonce']}). "
                "Check status with `poa_keys.py tx-status --txid ...` first; pass --allow-duplicate ONLY if intentionally sending a second transfer."
            )
            if args.notify:
                notify_process_in_flight(
                    "Duplicate Transfer Blocked",
                    process_id=str(dup["txid"]),
                    state=str(dup["state"]),
                    details=msg,
                    safety_status="🔒 DO NOT RESEND — duplicate transfer prevented (0 additional POA spent).",
                    preset="post",
                )
            print(json.dumps({"ok": False, "code": "DUPLICATE_DO_NOT_RESEND", "existing": dup, "error": msg}, indent=2))
            return 4

    binding = canonical_binding(
        op="native_transfer",
        wallet_alias=alias,
        actor=wallet["address"],
        target=to_addr,
        amount_micros=amt_micros,
        params={"to": to_addr, "amount": amt_str, "memo": memo},
    )
    if args.dry_run or not args.confirm:
        ctx = fetch_transfer_context(wallet["address"])
        eff_micros = int(ctx.get("effective_spendable_micros", 0))
        sufficient = eff_micros >= amt_micros
        remaining = format_micros_to_poa(max(0, eff_micros - amt_micros))
        probe_threshold_micros = parse_poa_to_micros(PROBE_THRESHOLD_POA, allow_zero=False)
        large_send = amt_micros > probe_threshold_micros
        tok = mint_token(
            binding,
            ttl_s=900 if large_send else 300,
            summary=f"Send {amt_str} POA from {alias} to {to_addr}",
        )
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script="poa_keys.py",
            argv=["transfer", "--from", alias, "--to", to_addr, "--amount", amt_str] + (["--memo", memo] if memo else []),
            summary=f"Send {format_poa_human(amt_str)} POA from {alias} to {to_label}",
            kind="large" if large_send else "spend",
            op="native_transfer",
            wallet_alias=alias,
            target=to_label,
            amount_poa=format_poa_human(amt_str),
            expires_at=int(tok["expires_at"]),
        ) is not None
        out = {
            "ok": True,
            "dry_run": True,
            "sufficient_balance": sufficient,
            "requires_inline_approval": large_send,
            "large_transfer_probe_recommended": large_send,
            "probe_threshold_poa": format_micros_to_poa(probe_threshold_micros),
            "from_alias": alias,
            "from_address": wallet["address"],
            "to_address": to_addr,
            "to_label": to_label,
            "amount_poa": amt_str,
            "amount_micros": amt_micros,
            "memo": memo,
            "checkpoint_height": ctx.get("checkpoint_height"),
            "checkpointed_balance_poa": ctx.get("checkpointed_poa"),
            "current_balance_poa": ctx.get("effective_spendable_poa"),
            "effective_spendable_poa": ctx.get("effective_spendable_poa"),
            "open_window_final_in_poa": ctx.get("open_window_final_in_poa"),
            "open_window_pending_out_poa": ctx.get("open_window_pending_out_poa"),
            "local_unseen_out_poa": ctx.get("local_unseen_out_poa"),
            "remaining_after_poa": remaining,
            "next_nonce": ctx["next_nonce"],
            "nonce_source": ctx.get("nonce_source"),
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            warn = "" if sufficient else "\n⚠️ Insufficient spendable balance."
            probe_note = (
                f"\n🧪 Large send (≥ {format_poa_human(format_micros_to_poa(probe_threshold_micros))} POA): tap 0.1 POA Probe First if you want to verify destination first."
                if large_send
                else ""
            )
            cp_line = (
                f" (snapshot {format_poa_human(ctx.get('checkpointed_poa'))} POA)"
                if ctx.get("checkpointed_poa") != ctx.get("effective_spendable_poa")
                else ""
            )
            send_preset(
                "confirm-large-spend" if large_send else "confirm-spend",
                text=(
                    f"📤 Confirm Send: {format_poa_human(amt_str)} POA\n"
                    f"• From: {alias} → {short_id(to_addr)}\n"
                    f"• Spendable: {format_poa_human(ctx.get('effective_spendable_poa'))} → {format_poa_human(remaining)} POA{cp_line}"
                    + (f"\n• Memo: {memo}" if memo else "")
                    + f"\n• Nonce #{ctx['next_nonce']} · expires in {tok['ttl_s']}s{probe_note}{warn}"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        if args.notify:
            notify_process_failed("POA Transfer", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    if args.notify:
        notify_process_started(
            f"Send {format_poa_human(amt_str)} POA",
            wallet=alias,
            details=f"To {short_id(to_addr)}" + (f" · memo {short_id(memo, 14, 4)}" if memo else ""),
        )
    try:
        ctx = fetch_transfer_context(wallet["address"])
        init_nonce = int(args.nonce) if getattr(args, "nonce", None) is not None else int(ctx["next_nonce"])
        res, txid, used_nonce = broadcast_transfer_with_nonce_heal(
            wallet,
            alias,
            to_address=to_addr,
            amount_poa=amt_str,
            memo=memo,
            nonce=max(1, init_nonce),
            cutoff=int(ctx["cutoff"]),
            parents=ctx["parents"],
            quiet_watch=bool(getattr(args, "quiet_watch", False)),
        )
        print(json.dumps(res, indent=2))
        if res.get("ok"):
            if args.notify:
                notify_process_completed(
                    f"Sent {format_poa_human(amt_str)} POA ({alias})",
                    summary=f"To {short_id(to_addr)} · watching for on-chain confirmation",
                    receipt=f"Tx {short_id(txid)} (nonce #{used_nonce})",
                    preset="post",
                )
            return 0
        if res.get("state") == STATE_BROADCAST_UNKNOWN or res.get("status") == "UNKNOWN":
            if args.notify:
                notify_process_in_flight(
                    f"Send {format_poa_human(amt_str)} POA ({alias})",
                    process_id=txid,
                    state=STATE_BROADCAST_UNKNOWN,
                    details=f"Node returned {res.get('http_status') or 'timeout'} — queued for automatic background check.",
                    safety_status="🔒 DO NOT RESEND — signed packet saved; you'll get an update once confirmed.",
                    preset="post",
                )
            return 4
        if args.notify:
            notify_process_failed(
                f"Send {format_poa_human(amt_str)} POA ({alias})",
                error_code=str(res.get("http_status") or res.get("status")),
                reason=str(res.get("error") or res.get("response")),
                safety_status="🛡️ 0 POA spent — safe to retry.",
            )
        return 5
    except Exception as e:
        if args.notify:
            notify_process_failed(
                "Native POA Transfer",
                step="Prepare / Sign",
                error_code="PREPARE_ERROR",
                reason=str(e),
                safety_status="🛡️ 0 POA spent — failed before broadcast.",
            )
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 5


def cmd_tx_status(args: argparse.Namespace) -> int:
    """Non-blocking 3-path transaction status check respecting Retry-After negative cache."""
    txid = args.txid.strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", txid):
        raise ValueError("txid must be a 64-character hex string")

    # Recover metadata from local journal / watch queue if present
    prior_state: Optional[str] = None
    from_addr: Optional[str] = None
    intent_id: Optional[str] = args.intent
    tx_nonce: Optional[int] = None
    jfile = tx_journal_dir() / f"{txid}.json"
    jrec: Optional[Dict[str, Any]] = None
    if jfile.exists():
        try:
            jrec = json.loads(jfile.read_text(encoding="utf-8"))
            prior_state = jrec.get("state") or prior_state
            body = jrec.get("body") if isinstance(jrec.get("body"), dict) else {}
            from_addr = body.get("from") or from_addr
            if isinstance(body.get("nonce"), int):
                tx_nonce = body["nonce"]
            memo = str(body.get("memo") or "")
            if not intent_id and memo.startswith("poadomains:"):
                intent_id = memo.split("poadomains:", 1)[1].strip()
        except Exception:
            pass

    q_item = load_watch_queue().get("items", {}).get(txid)
    if isinstance(q_item, dict):
        prior_state = q_item.get("state") or prior_state
        from_addr = q_item.get("from_addr") or from_addr
        intent_id = intent_id or q_item.get("intent_id")
        if tx_nonce is None and isinstance(q_item.get("nonce"), int):
            tx_nonce = q_item["nonce"]

    if args.address:
        from_addr = validate_poa_address(args.address)
    elif args.alias:
        _, w = load_wallet(args.alias)
        from_addr = w["address"]

    c_st, st_body, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/status", timeout=10)
    cp_height = st_body.get("checkpoint_height") if (c_st == 200 and isinstance(st_body, dict)) else None
    k_quorum = int(st_body.get("K") or DEFAULT_QUORUM_K) if (c_st == 200 and isinstance(st_body, dict)) else DEFAULT_QUORUM_K

    # Path 1: Address explorer
    addr_tx = None
    ad_body: Dict[str, Any] = {}
    if from_addr:
        c_ad, raw_ad, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{from_addr}", timeout=10)
        if c_ad == 200 and isinstance(raw_ad, dict):
            ad_body = raw_ad
            for t in ad_body.get("txs") or []:
                if isinstance(t, dict) and t.get("id") == txid:
                    addr_tx = t
                    break

    # Path 2: Guarded receipt API
    rcpt_res = fetch_receipt_guarded(txid)
    receipt = rcpt_res.get("receipt") if rcpt_res.get("ok") else None
    receipt_not_found = bool(rcpt_res.get("not_found"))

    # If ledger returned explicit 404 and we know tx_nonce, check sender's live next_nonce for nonce-superseded proof
    confirmed_next_nonce: Optional[int] = None
    if receipt_not_found and addr_tx is None and tx_nonce is not None and from_addr:
        latest_out = next(
            (t for t in (ad_body.get("txs") or []) if isinstance(t, dict) and t.get("from_addr") == from_addr and t.get("id")),
            None,
        )
        if latest_out:
            r_lat = fetch_receipt_guarded(latest_out["id"])
            nn = (r_lat.get("receipt") or {}).get("next_nonce") if r_lat.get("ok") else None
            if isinstance(nn, int) and nn >= 1:
                confirmed_next_nonce = nn

    # Path 3: Escrow intent diagnostic
    escrow_diag = None
    if intent_id:
        q = urllib.parse.urlencode({"id": intent_id, "txid": txid})
        c_es, es_body, _ = http_get_json_with_headers(f"{POA_DOMAINS_ORIGIN}/v1/escrow/intent?{q}", timeout=10)
        if c_es == 200 and isinstance(es_body, dict):
            escrow_diag = es_body

    verdict = classify_tx_state(
        receipt=receipt,
        addr_tx=addr_tx,
        escrow_intent_status=escrow_diag,
        current_checkpoint_height=cp_height,
        k_quorum=k_quorum,
        prior_state=prior_state,
        tx_nonce=tx_nonce,
        confirmed_next_nonce=confirmed_next_nonce,
        receipt_not_found=receipt_not_found,
    )
    # Persist resolved state back into local native journal when journal file exists
    if isinstance(jrec, dict) and verdict["state"] != STATE_BROADCAST_UNKNOWN:
        jrec["state"] = verdict["state"]
        jrec["do_not_resend"] = verdict["do_not_resend"]
        if verdict["state"] == STATE_REJECTED_DEFINITIVE:
            jrec["status"] = "REJECTED"
        elif verdict["state"] in (STATE_INCLUDED_OPEN_WINDOW, STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED):
            jrec["status"] = "SUBMITTED"
        jrec["last_checked_at"] = int(time.time())
        jrec["last_check"] = verdict
        _journal_native_tx(txid, jrec)

    out = {
        "ok": True,
        "txid": txid,
        "from_addr": from_addr,
        "tx_nonce": tx_nonce,
        "intent_id": intent_id,
        "checkpoint_height": cp_height,
        "watched_in_background": isinstance(q_item, dict),
        "receipt_throttled": bool(rcpt_res.get("throttled")),
        "retry_not_before": rcpt_res.get("retry_not_before"),
        **verdict,
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_checkpoint_health(args: argparse.Namespace) -> int:
    health = inspect_checkpoint_health()
    q = load_watch_queue()
    health["active_watch_count"] = len(q.get("items", {}))
    print(json.dumps(health, indent=2))
    return 0 if health.get("ok") else 5


def cmd_watch_list(args: argparse.Namespace) -> int:
    q = load_watch_queue()
    items = list(q.get("items", {}).values())
    print(json.dumps({"ok": True, "count": len(items), "items": items}, indent=2))
    return 0


def cmd_sign_proof(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.alias)
    binding = canonical_binding(
        op="sign_proof",
        wallet_alias=alias,
        actor=wallet["address"],
        target=wallet["address"],
        amount_micros=0,
        params={"message": args.message},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Sign ownership proof with '{alias}'")
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "alias": alias,
                    "address": wallet["address"],
                    "message": args.message,
                    "confirm_token": tok["confirm_token"],
                    "expires_at": tok["expires_at"],
                },
                indent=2,
            )
        )
        if args.notify:
            send_preset(
                "confirm-key",
                text=f"✍️ Verify Ownership Proof Signature\n• Wallet: {alias} ({wallet['address']})\n• Message: {args.message}\n• Spend: 0 POA | Expires in {tok['ttl_s']}s",
            )
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    env = sign_ownership_proof(wallet["privkey"], message=args.message)
    print(json.dumps({"ok": True, "envelope": env}, indent=2))
    if args.notify:
        notify_process_completed(f"Ownership Proof Signed ({alias})", summary=f"Signed by {wallet['address']}", preset="post")
    return 0


def cmd_verify_proof(args: argparse.Namespace) -> int:
    env = json.loads(Path(args.file).read_text(encoding="utf-8"))
    valid = verify_ownership_proof(env)
    print(json.dumps({"ok": valid, "valid": valid, "address": env.get("proof", {}).get("address")}, indent=2))
    return 0 if valid else 2


def cmd_join_pow(args: argparse.Namespace) -> int:
    code, data = _http_json(f"{MINEPOA_BASE}/api/join-pow", timeout=10)
    print(json.dumps({"ok": code == 200, "http_status": code, "join_pow": data}, indent=2))
    return 0 if code == 200 else 5


def main() -> int:
    parser = argparse.ArgumentParser(description="PoA Self-Custody Key Vault & Native Operations (poa-keygen compatible)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate offline poa-keygen v1 keypair")
    p_gen.add_argument("--alias", required=True)
    p_gen.add_argument("--tag", default="")
    p_gen.add_argument("--default", action="store_true")
    p_gen.add_argument("--notify", action="store_true")

    p_imp = sub.add_parser("import", help="Import existing wallet.json or Base58 privkey safely")
    p_imp.add_argument("--alias", required=True)
    p_imp.add_argument("--file", help="Path to wallet.json")
    p_imp.add_argument("--privkey-file", help="Path to 0600 file containing Base58 privkey")
    p_imp.add_argument("--privkey-stdin", action="store_true", help="Read Base58 privkey or wallet.json from stdin")
    p_imp.add_argument("--tag", default="")
    p_imp.add_argument("--default", action="store_true")
    p_imp.add_argument("--notify", action="store_true")

    p_ls = sub.add_parser("list", help="List vaulted wallets (public metadata only)")
    p_ls.add_argument("--with-balances", action="store_true")

    p_def = sub.add_parser("set-default", help="Set default active wallet alias")
    p_def.add_argument("--alias", required=True)

    p_ren = sub.add_parser("rename", help="Rename wallet alias")
    p_ren.add_argument("--old", required=True)
    p_ren.add_argument("--new", required=True)

    p_del = sub.add_parser("delete", help="Delete a wallet (requires dry-run + confirm token)")
    p_del.add_argument("--alias", required=True)
    p_del.add_argument("--dry-run", action="store_true")
    p_del.add_argument("--confirm", default=None)
    p_del.add_argument("--notify", action="store_true")

    p_exp = sub.add_parser("export-secret", help="Double-gated secret export for offline backup")
    p_exp.add_argument("--alias", required=True)
    p_exp.add_argument("--dry-run", action="store_true")
    p_exp.add_argument("--confirm", default=None)
    p_exp.add_argument("--notify", action="store_true")

    p_bal = sub.add_parser("balance", help="Live read-only PoA balance & tx check (poa-keygen/check.html)")
    p_bal.add_argument("--alias", default=None)
    p_bal.add_argument("--address", default=None)
    p_bal.add_argument("--all", action="store_true")
    p_bal.add_argument("--verbose", action="store_true", help="Include recent_txs arrays in --all output")
    p_bal.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_tx = sub.add_parser("transfer", help="Native PoA mainnet transfer (dry-run + confirm token)")
    p_tx.add_argument("--from", dest="from_wallet", default=None)
    p_tx.add_argument("--to", required=True)
    p_tx.add_argument("--amount", required=True)
    p_tx.add_argument("--memo", default="")
    p_tx.add_argument("--nonce", type=int, default=None, help="Optional explicit sender nonce override")
    p_tx.add_argument("--allow-duplicate", action="store_true", help="Override DO_NOT_RESEND duplicate transfer guard")
    p_tx.add_argument("--quiet-watch", action="store_true", help="Track in background without per-tx Telegram alerts (batch mode)")
    p_tx.add_argument("--dry-run", action="store_true")
    p_tx.add_argument("--confirm", default=None)
    p_tx.add_argument("--notify", action="store_true")

    p_ts = sub.add_parser("tx-status", help="Non-blocking 3-path tx finality & checkpoint status check")
    p_ts.add_argument("--txid", required=True)
    p_ts.add_argument("--alias", default=None)
    p_ts.add_argument("--address", default=None)
    p_ts.add_argument("--intent", default=None)

    sub.add_parser("checkpoint-health", help="Live checkpoint height, age vs nominal 30m lag, anchors & epoch close records")
    sub.add_parser("watch-list", help="List transactions currently tracked by the 1-minute background watcher")

    p_sp = sub.add_parser("sign-proof", help="Sign domain-separated ownership proof")
    p_sp.add_argument("--alias", default=None)
    p_sp.add_argument("--message", required=True)
    p_sp.add_argument("--dry-run", action="store_true")
    p_sp.add_argument("--confirm", default=None)
    p_sp.add_argument("--notify", action="store_true")

    p_vp = sub.add_parser("verify-proof", help="Verify an ownership proof JSON file")
    p_vp.add_argument("--file", required=True)

    sub.add_parser("join-pow", help="Check minepoa.com admission PoW requirement")

    args = parser.parse_args()
    dispatch = {
        "generate": cmd_generate,
        "import": cmd_import,
        "list": cmd_list,
        "set-default": cmd_set_default,
        "rename": cmd_rename,
        "delete": cmd_delete,
        "export-secret": cmd_export_secret,
        "balance": cmd_balance,
        "transfer": cmd_transfer,
        "tx-status": cmd_tx_status,
        "checkpoint-health": cmd_checkpoint_health,
        "watch-list": cmd_watch_list,
        "sign-proof": cmd_sign_proof,
        "verify-proof": cmd_verify_proof,
        "join-pow": cmd_join_pow,
    }
    try:
        return dispatch[args.cmd](args)
    except (CryptoError, ValueError, FileNotFoundError, FileExistsError) as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
