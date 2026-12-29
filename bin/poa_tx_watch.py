#!/usr/bin/env python3
"""
poa_tx_watch.py — Fast, Low-Noise 1-Minute Background Receipt & Checkpoint Watcher.

Advances every entry in `~/.poa-domains/watch_queue.json` through the 6-state fund lifecycle:
  BROADCAST_UNKNOWN -> INCLUDED_OPEN_WINDOW -> PEER_FINAL -> CHECKPOINT_COVERED (or REJECTED_DEFINITIVE)

Speed & Noise Guarantees:
- Pre-fetches unique sender address explorers in parallel over the pooled IPv4 session (< 1s typical).
- Respects shared Retry-After negative cache & 20/min tx-lookup budget.
- Skips redundant "Tap Run Escrow Detect" notifications when escrow already credited the deposit
  or when `quiet_watch=True` (batch-managed transfers).
- Coalesces multi-tx transitions in the same minute into ONE clean summary card.
- Retires already-notified peer-final transfers quietly on checkpoint cover (no redundant double-alerts).
"""

from __future__ import annotations

import json
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_http import format_poa_human, short_id
from poa_notify import (
    notify_process_completed,
    notify_process_failed,
    send_preset,
)
from poa_tx_guard import (
    MINEPOA_BASE,
    POA_DOMAINS_ORIGIN,
    STATE_CHECKPOINT_COVERED,
    STATE_PEER_FINAL,
    STATE_REJECTED_DEFINITIVE,
    classify_tx_state,
    fetch_receipt_guarded,
    http_get_json_with_headers,
    load_watch_queue,
    save_watch_queue,
)


def _update_native_journal_state(txid: str, new_state: str, meta: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    p = (state_dir or get_state_dir()) / "journal" / "native" / f"{txid}.json"
    if not p.exists():
        return
    try:
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec["state"] = new_state
        if new_state == STATE_REJECTED_DEFINITIVE:
            rec["status"] = "REJECTED"
        elif new_state in (STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED):
            rec["status"] = "SUBMITTED"
        rec["do_not_resend"] = meta.get("do_not_resend", True)
        rec["last_checked_at"] = int(time.time())
        rec["last_check"] = meta
        p.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def _resolve_sender_next_nonce(
    from_addr: str,
    addr_obj: Dict[str, Any],
    nonce_cache: Dict[str, Optional[int]],
    *,
    state_dir: Optional[Path] = None,
) -> Optional[int]:
    if from_addr in nonce_cache:
        return nonce_cache[from_addr]
    latest_out = next(
        (t for t in (addr_obj.get("txs") or []) if isinstance(t, dict) and t.get("from_addr") == from_addr and t.get("id")),
        None,
    )
    if not latest_out:
        nonce_cache[from_addr] = None
        return None
    r = fetch_receipt_guarded(latest_out["id"], state_dir=state_dir)
    nn = (r.get("receipt") or {}).get("next_nonce") if r.get("ok") else None
    val = int(nn) if isinstance(nn, int) and nn >= 1 else None
    nonce_cache[from_addr] = val
    return val


def _load_locally_credited_txids(state_dir: Optional[Path] = None) -> set[str]:
    """Scan local batch states & succeeded detect journals for deposits already credited by escrow."""
    sd = state_dir or get_state_dir()
    credited: set[str] = set()
    bdir = sd / "batches"
    if bdir.is_dir():
        for p in bdir.glob("fund_*.json"):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for rec in data.values():
                        if isinstance(rec, dict) and rec.get("credited") is True and isinstance(rec.get("deposit_txid"), str):
                            credited.add(rec["deposit_txid"])
            except Exception:
                pass
    jdir = sd / "journal" / "domains"
    if jdir.is_dir():
        for p in jdir.glob("*detect*.json"):
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(rec, dict) or rec.get("action") != "detect" or rec.get("status") != "SUCCEEDED":
                    continue
                txid = ((rec.get("envelope") or {}).get("command") or {}).get("params", {}).get("txid")
                if isinstance(txid, str) and txid:
                    credited.add(txid)
            except Exception:
                pass
    return credited


def inspect_watched_tx(
    item: Dict[str, Any],
    *,
    current_checkpoint_height: Optional[int],
    k_quorum: int,
    addr_cache: Dict[str, Dict[str, Any]],
    nonce_cache: Optional[Dict[str, Optional[int]]] = None,
    local_credited_txids: Optional[set[str]] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    txid = item["txid"]
    from_addr = item["from_addr"]
    intent_id = item.get("intent_id")
    tx_nonce = item.get("nonce") if isinstance(item.get("nonce"), int) else None

    # Path 1: Lightweight address explorer (pre-fetched / cached per run per address)
    if from_addr not in addr_cache:
        c_ad, ad, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{from_addr}", timeout=8)
        addr_cache[from_addr] = ad if (c_ad == 200 and isinstance(ad, dict)) else {}
    ad_obj = addr_cache.get(from_addr) or {}
    addr_tx = None
    for t in ad_obj.get("txs") or []:
        if isinstance(t, dict) and t.get("id") == txid:
            addr_tx = t
            break

    # Path 2: Guarded receipt read (honors Retry-After negative cache)
    rcpt_res = fetch_receipt_guarded(txid, state_dir=state_dir)
    receipt = rcpt_res.get("receipt") if rcpt_res.get("ok") else None
    receipt_not_found = bool(rcpt_res.get("not_found"))

    confirmed_next_nonce: Optional[int] = None
    if receipt_not_found and addr_tx is None and tx_nonce is not None and from_addr:
        nc = nonce_cache if nonce_cache is not None else {}
        confirmed_next_nonce = _resolve_sender_next_nonce(from_addr, ad_obj, nc, state_dir=state_dir)

    # Path 3: Escrow intent diagnostic (for poadomains:<intent> deposits)
    escrow_diag = None
    escrow_credited = bool(local_credited_txids and txid in local_credited_txids)
    if intent_id and not escrow_credited:
        q = urllib.parse.urlencode({"id": intent_id, "txid": txid})
        c_es, es, _ = http_get_json_with_headers(f"{POA_DOMAINS_ORIGIN}/v1/escrow/intent?{q}", timeout=8)
        if c_es == 200 and isinstance(es, dict):
            escrow_diag = es
            escrow_credited = str(es.get("status", "")).lower() == "credited"

    verdict = classify_tx_state(
        receipt=receipt,
        addr_tx=addr_tx,
        escrow_intent_status=escrow_diag,
        current_checkpoint_height=current_checkpoint_height,
        k_quorum=k_quorum,
        prior_state=item.get("state"),
        tx_nonce=tx_nonce,
        confirmed_next_nonce=confirmed_next_nonce,
        receipt_not_found=receipt_not_found,
    )
    verdict["receipt_throttled"] = bool(rcpt_res.get("throttled"))
    verdict["retry_not_before"] = rcpt_res.get("retry_not_before")
    verdict["escrow_credited"] = escrow_credited
    return verdict


def _send_peer_final_notifications(
    ready_deposits: List[Dict[str, Any]],
    ready_transfers: List[Dict[str, Any]],
    k_quorum: int,
) -> None:
    if len(ready_deposits) == 1:
        it = ready_deposits[0]
        who = it.get("wallet_alias") or short_id(it.get("from_addr"))
        amt = format_poa_human(it.get("amount_poa"))
        send_preset(
            "escrow-detect-ready",
            text=f"⚡ Deposit ready: {who} · {amt} POA\nTap 🔎 Run Escrow Detect (intent {short_id(it.get('intent_id'))}).",
        )
    elif len(ready_deposits) > 1:
        send_preset(
            "escrow-detect-ready",
            text=f"⚡ {len(ready_deposits)} deposits ready for escrow detect.",
        )

    if len(ready_transfers) == 1:
        it = ready_transfers[0]
        who = it.get("wallet_alias") or short_id(it.get("from_addr"))
        amt = format_poa_human(it.get("amount_poa"))
        notify_process_completed(
            f"Transfer confirmed ({who} · {amt} POA)",
            receipt=short_id(it.get("txid")),
            preset="post",
        )
    elif len(ready_transfers) > 1:
        send_preset("post", text=f"✅ {len(ready_transfers)} transfers confirmed.")


def run_watch_cycle(*, notify: bool = True, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    q = load_watch_queue(state_dir)
    items = q.get("items", {})
    if not items:
        return {"ok": True, "watched": 0, "transitions": []}

    c_st, st, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/status", timeout=8)
    cp_height = st.get("checkpoint_height") if (c_st == 200 and isinstance(st, dict)) else None
    k_quorum = int(st.get("K") or 5) if (c_st == 200 and isinstance(st, dict)) else 5

    # Pre-fetch unique sender addresses in parallel (eliminates serial per-address stalls)
    addr_cache: Dict[str, Dict[str, Any]] = {}
    unique_addrs = sorted({it["from_addr"] for it in items.values() if it.get("from_addr")})
    if len(unique_addrs) > 1:
        def _fetch_addr(a: str) -> tuple[str, Dict[str, Any]]:
            c_ad, ad, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{a}", timeout=8)
            return a, (ad if (c_ad == 200 and isinstance(ad, dict)) else {})

        with ThreadPoolExecutor(max_workers=min(6, len(unique_addrs))) as ex:
            for a, ad in ex.map(_fetch_addr, unique_addrs):
                addr_cache[a] = ad

    nonce_cache: Dict[str, Optional[int]] = {}
    local_credited_txids = (
        _load_locally_credited_txids(state_dir)
        if any(it.get("intent_id") for it in items.values())
        else set()
    )
    transitions = []
    to_remove = []
    ready_deposits: List[Dict[str, Any]] = []
    ready_transfers: List[Dict[str, Any]] = []
    newly_checkpointed: List[Dict[str, Any]] = []

    for txid, item in list(items.items()):
        prev_state = item.get("state")
        verdict = inspect_watched_tx(
            item,
            current_checkpoint_height=cp_height,
            k_quorum=k_quorum,
            addr_cache=addr_cache,
            nonce_cache=nonce_cache,
            local_credited_txids=local_credited_txids,
            state_dir=state_dir,
        )
        new_state = verdict["state"]
        item["state"] = new_state
        item["do_not_resend"] = verdict["do_not_resend"]
        item["atts"] = verdict.get("atts", 0)
        item["updated_at"] = int(time.time())
        _update_native_journal_state(txid, new_state, verdict, state_dir=state_dir)

        if new_state != prev_state:
            transitions.append({"txid": txid, "from": prev_state, "to": new_state, "atts": verdict.get("atts")})

        quiet = bool(item.get("quiet_watch"))

        # Milestone 1: Peer-Final (skip detect prompt if already credited in escrow or batch-managed)
        if new_state == STATE_PEER_FINAL and not item.get("notified_peer_final"):
            item["notified_peer_final"] = True
            if notify and not quiet:
                if item.get("intent_id"):
                    if not verdict.get("escrow_credited"):
                        ready_deposits.append({**item, "atts": verdict.get("atts", k_quorum)})
                else:
                    ready_transfers.append({**item, "atts": verdict.get("atts", k_quorum)})

        # Milestone 2: Checkpoint Covered — retire quietly if already notified at Peer-Final
        if new_state == STATE_CHECKPOINT_COVERED:
            if notify and not quiet and not item.get("notified_peer_final") and not item.get("notified_checkpointed"):
                item["notified_checkpointed"] = True
                newly_checkpointed.append(item)
            to_remove.append(txid)

        # Auto-retire already-notified PEER_FINAL deposits once escrow credited or > 3h old (explorer omits height)
        age_s = int(time.time()) - int(item.get("created_at", 0) or 0)
        if new_state == STATE_PEER_FINAL and item.get("notified_peer_final"):
            if verdict.get("escrow_credited") or age_s > 3 * 3600:
                to_remove.append(txid)

        # Terminal failure: Rejected definitively
        if new_state == STATE_REJECTED_DEFINITIVE:
            if notify and not quiet:
                who = item.get("wallet_alias") or short_id(item.get("from_addr"))
                amt = format_poa_human(item.get("amount_poa"))
                notify_process_failed(
                    f"Transfer Rejected ({who} · {amt} POA)",
                    error_code=str(verdict.get("reject_code") or "REJECTED"),
                    reason=str(verdict.get("reject_hint") or "Rejected by ledger"),
                    safety_status="🛡️ 0 POA spent — safe to retry.",
                    preset="retry",
                )
            to_remove.append(txid)

        # Prune stale watches older than 24h
        if age_s > 24 * 3600:
            to_remove.append(txid)

    if notify:
        _send_peer_final_notifications(ready_deposits, ready_transfers, k_quorum)
        if len(newly_checkpointed) == 1:
            it = newly_checkpointed[0]
            who = it.get("wallet_alias") or short_id(it.get("from_addr"))
            amt = format_poa_human(it.get("amount_poa"))
            notify_process_completed(
                f"Transfer Finalized ({who} · {amt} POA)",
                summary=f"Included in snapshot h{cp_height}",
                receipt=f"Tx {short_id(it.get('txid'))}",
                preset="post",
            )
        elif len(newly_checkpointed) > 1:
            send_preset(
                "post",
                text=f"✅ {len(newly_checkpointed)} transfers finalized in snapshot h{cp_height}.",
            )

    for txid in set(to_remove):
        items.pop(txid, None)
    q["items"] = items
    save_watch_queue(q, state_dir)
    return {"ok": True, "watched_remaining": len(items), "checkpoint_height": cp_height, "transitions": transitions}


def main() -> int:
    notify = "--no-notify" not in sys.argv
    res = run_watch_cycle(notify=notify)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
