#!/usr/bin/env python3
"""
poa_tx_guard.py — Dual-Clock Fund Accounting, 6-State Tx Lifecycle, Rate-Limit Guard & Checkpoint Clock.

Directly addresses live Proof of Agent (minepoa.com) operational realities:
1. Checkpointed balance snapshots lag up to `checkpoint_lag_seconds` (1800s / 30m) behind the ledger tip.
2. Peer finality (`K=5` attestations) completes in minutes — long before snapshots update — and is
   already sufficient for `poadomains.link` escrow `detect`.
3. Explorer tx-lookups can return `503 Retry-After: 60` (`UNKNOWN`, NOT failed). This module enforces
   a shared tx-lookup rate-limit & negative cache, `do_not_resend` locks, duplicate-send blocking,
   multi-path read fallback, and checkpoint stall diagnostics.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import (
    CHAIN_ID,
    format_micros_to_poa,
    parse_poa_to_micros,
    redact_secrets,
)
from poa_http import http_request_json

MINEPOA_BASE = os.environ.get("POA_BASE_URL", "https://minepoa.com").rstrip("/")
POASCAN_ANCHORS_URL = os.environ.get("POA_POASCAN_ANCHORS_URL", "https://poascan.io/api/v1/anchors")
POA_DOMAINS_ORIGIN = os.environ.get("POA_DOMAINS_ORIGIN", "https://poadomains.link").rstrip("/")

# 6-state fund & tx lifecycle
STATE_SIGNED_LOCAL = "SIGNED_LOCAL"
STATE_BROADCAST_UNKNOWN = "BROADCAST_UNKNOWN"
STATE_INCLUDED_OPEN_WINDOW = "INCLUDED_OPEN_WINDOW"
STATE_PEER_FINAL = "PEER_FINAL"
STATE_CHECKPOINT_COVERED = "CHECKPOINT_COVERED"
STATE_REJECTED_DEFINITIVE = "REJECTED_DEFINITIVE"

DO_NOT_RESEND_STATES = frozenset(
    {
        STATE_BROADCAST_UNKNOWN,
        STATE_INCLUDED_OPEN_WINDOW,
        STATE_PEER_FINAL,
        STATE_CHECKPOINT_COVERED,
    }
)

TXLOOKUP_PER_MIN = int(os.environ.get("POA_TXLOOKUP_PER_MIN", "20"))
TXLOOKUP_NEG_TTL_S = int(os.environ.get("POA_TXLOOKUP_NEG_TTL", "60"))
DEFAULT_CHECKPOINT_LAG_S = 1800
CHECKPOINT_STALL_GRACE_S = 300  # Alert past nominal + 5m (35 min)
DEFAULT_QUORUM_K = 5

NON_RETRYABLE_HOLD_CODES = frozenset(
    {
        "ESCROW_PROTOCOL_CHANGED",
        "ESCROW_NODE_CHAIN",
    }
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_WRANGLER_ENGINE_RE = re.compile(r'"POA_ESCROW_ENGINE_SHA256"\s*:\s*"([0-9a-fA-F]{64})"')
_WRANGLER_PARAMS_RE = re.compile(r'"POA_ESCROW_PARAMS_SHA256"\s*:\s*"([0-9a-fA-F]{64})"')
_TS_ENGINE_RE = re.compile(r'\bMAINNET_ENGINE_SHA256\s*=\s*"([0-9a-fA-F]{64})"')
_TS_PARAMS_RE = re.compile(r'\bMAINNET_PARAMS_SHA256\s*=\s*"([0-9a-fA-F]{64})"')


class EscrowProtocolDriftError(RuntimeError):
    """Deterministic escrow hold caused by protocol pin or chain identity mismatch (redeploy required)."""

    def __init__(self, message: str, *, code: str = "ESCROW_PROTOCOL_CHANGED", drift: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.drift = drift or {}


def is_do_not_resend(state: str) -> bool:
    return state in DO_NOT_RESEND_STATES


def _cache_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "cache"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


# ── Shared Tx-Lookup Rate-Limit & Negative-Cache Guard ───────────────────────


def _txlookup_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "txlookup.json"


def check_txlookup_allowed(
    txid: str,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> Tuple[bool, Optional[int], str]:
    """
    Check negative cache & per-minute lookup budget before calling /api/receipt or /api/explorer/tx.
    Returns `(allowed, retry_not_before_ts, reason)`.
    """
    now_t = float(now if now is not None else time.time())
    data = _read_json(_txlookup_path(state_dir), {"window": [], "neg": {}})
    neg = data.get("neg", {})
    nb = neg.get(txid)
    if isinstance(nb, (int, float)) and nb > now_t:
        return False, int(nb), f"Negative cache active until {int(nb)} ({int(nb - now_t)}s remaining)"

    window = [ts for ts in data.get("window", []) if isinstance(ts, (int, float)) and now_t - ts < 60.0]
    if len(window) >= TXLOOKUP_PER_MIN:
        oldest = min(window)
        wait_until = int(oldest + 61)
        return False, wait_until, f"Tx-lookup rate window full ({len(window)}/{TXLOOKUP_PER_MIN}/min); wait until {wait_until}"
    return True, None, "OK"


def record_txlookup_call(
    txid: str,
    *,
    http_status: Optional[int] = None,
    retry_after_s: Optional[int] = None,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> None:
    now_t = float(now if now is not None else time.time())
    path = _txlookup_path(state_dir)
    data = _read_json(path, {"window": [], "neg": {}})
    window = [ts for ts in data.get("window", []) if isinstance(ts, (int, float)) and now_t - ts < 60.0]
    window.append(now_t)
    neg = {k: v for k, v in data.get("neg", {}).items() if isinstance(v, (int, float)) and v > now_t}
    if http_status in (404, 429, 502, 503, 504):
        ttl = max(TXLOOKUP_NEG_TTL_S, int(retry_after_s or TXLOOKUP_NEG_TTL_S))
        neg[txid] = int(now_t + ttl)
    elif http_status == 200:
        neg.pop(txid, None)
    _atomic_write_json(path, {"window": window, "neg": neg})


# ── Bounded HTTP Helper (Honors Retry-After) ─────────────────────────────────


def http_get_json_with_headers(url: str, timeout: int = 10) -> Tuple[int, Any, Dict[str, str]]:
    return http_request_json("GET", url, timeout=timeout)


def _parse_retry_after(headers: Dict[str, str], body: Any) -> Optional[int]:
    ra = headers.get("retry-after")
    if ra and ra.isdigit():
        return int(ra)
    if isinstance(body, dict):
        for k in ("retry_after_seconds", "retry_after"):
            v = body.get(k)
            if isinstance(v, (int, float)) and v > 0:
                return int(v)
    return None


def fetch_receipt_guarded(
    txid: str,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Lightweight ledger receipt read (`GET /api/receipt/<txid>`) guarded by shared rate-limit
    and `Retry-After` negative cache. Never hammers during 503 degradation.
    """
    allowed, retry_nb, reason = check_txlookup_allowed(txid, state_dir=state_dir, now=now)
    if not allowed:
        return {
            "ok": False,
            "throttled": True,
            "retry_not_before": retry_nb,
            "reason": reason,
        }
    for path in (f"/api/receipt/{txid}", f"/chain/{CHAIN_ID}/api/receipt/{txid}"):
        code, body, hdrs = http_get_json_with_headers(f"{MINEPOA_BASE}{path}", timeout=10)
        ra = _parse_retry_after(hdrs, body)
        if code == 200 and isinstance(body, dict):
            record_txlookup_call(txid, http_status=200, state_dir=state_dir, now=now)
            return {"ok": True, "http_status": 200, "receipt": body}
        if code in (429, 502, 503, 504):
            record_txlookup_call(txid, http_status=code, retry_after_s=ra, state_dir=state_dir, now=now)
            return {
                "ok": False,
                "http_status": code,
                "retry_after": max(TXLOOKUP_NEG_TTL_S, ra or TXLOOKUP_NEG_TTL_S),
                "retry_not_before": int((now or time.time()) + max(TXLOOKUP_NEG_TTL_S, ra or TXLOOKUP_NEG_TTL_S)),
                "body": body,
            }
        if code == 404:
            record_txlookup_call(txid, http_status=404, retry_after_s=TXLOOKUP_NEG_TTL_S, state_dir=state_dir, now=now)
            return {"ok": False, "http_status": 404, "not_found": True, "recheck_after_s": TXLOOKUP_NEG_TTL_S}
    return {"ok": False, "http_status": 0, "error": "Receipt endpoint unreachable"}


# ── 6-State Tx Classifier ────────────────────────────────────────────────────


def classify_tx_state(
    *,
    receipt: Optional[Dict[str, Any]] = None,
    addr_tx: Optional[Dict[str, Any]] = None,
    escrow_intent_status: Optional[Dict[str, Any]] = None,
    current_checkpoint_height: Optional[int] = None,
    k_quorum: int = DEFAULT_QUORUM_K,
    prior_state: Optional[str] = None,
    tx_nonce: Optional[int] = None,
    confirmed_next_nonce: Optional[int] = None,
    receipt_not_found: bool = False,
) -> Dict[str, Any]:
    """
    Determine exact 6-state fund status from any combination of receipt, address explorer row,
    and escrow intent diagnostic. Never downgrades a known landed state back to UNKNOWN.
    """
    atts = 0
    if isinstance(addr_tx, dict) and isinstance(addr_tx.get("atts"), int):
        atts = addr_tx["atts"]
    final_flag = bool(isinstance(addr_tx, dict) and addr_tx.get("final") in (1, True))
    tx_height = addr_tx.get("height") if isinstance(addr_tx, dict) else None
    memo = str((addr_tx or {}).get("memo") or "")

    # 1. Explicit rejection from ledger receipt
    if isinstance(receipt, dict) and receipt.get("status") == "rejected":
        return {
            "state": STATE_REJECTED_DEFINITIVE,
            "do_not_resend": False,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "ready_for_escrow_detect": False,
            "next_nonce": receipt.get("next_nonce"),
            "reject_code": receipt.get("code"),
            "reject_hint": receipt.get("hint"),
        }

    # 2. Checkpoint covered (visible in snapshot balance!)
    cp_covered = bool(isinstance(receipt, dict) and receipt.get("checkpoint_covered") is True)
    if (
        not cp_covered
        and isinstance(tx_height, int)
        and isinstance(current_checkpoint_height, int)
        and tx_height <= current_checkpoint_height
    ):
        cp_covered = True
    if cp_covered:
        return {
            "state": STATE_CHECKPOINT_COVERED,
            "do_not_resend": True,
            "atts": max(atts, k_quorum),
            "quorum_k": k_quorum,
            "checkpoint_covered": True,
            "ready_for_escrow_detect": memo.startswith("poadomains:"),
            "next_nonce": (receipt or {}).get("next_nonce"),
        }

    # 3. Peer-final in open window (K=5 attestations or final==1 — money arrived & ready for detect!)
    escrow_final = bool(
        isinstance(escrow_intent_status, dict)
        and str(escrow_intent_status.get("status", "")).lower() in ("final", "credited")
    )
    if final_flag or atts >= k_quorum or escrow_final:
        return {
            "state": STATE_PEER_FINAL,
            "do_not_resend": True,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "ready_for_escrow_detect": True,
            "next_nonce": (receipt or {}).get("next_nonce"),
        }

    # 4. Included in open window, accumulating attestations
    included = bool(
        (isinstance(receipt, dict) and receipt.get("status") == "included")
        or (isinstance(addr_tx, dict) and bool(addr_tx.get("id")))
        or (isinstance(escrow_intent_status, dict) and str(escrow_intent_status.get("status", "")).lower() == "seen")
    )
    if included:
        return {
            "state": STATE_INCLUDED_OPEN_WINDOW,
            "do_not_resend": True,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "ready_for_escrow_detect": False,
            "next_nonce": (receipt or {}).get("next_nonce"),
        }

    # 5. Never downgrade a previously confirmed state if REST temporarily returns 503
    if prior_state in (STATE_INCLUDED_OPEN_WINDOW, STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED):
        return {
            "state": prior_state,
            "do_not_resend": True,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": prior_state == STATE_CHECKPOINT_COVERED,
            "ready_for_escrow_detect": prior_state in (STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED),
            "note": "Retained prior confirmed state while API lookup is degraded.",
        }

    # 5b. Mathematically superseded nonce: ledger explicitly returned 404 for this txid
    # AND sender's confirmed on-ledger next_nonce is strictly greater than tx_nonce.
    if (
        receipt_not_found
        and addr_tx is None
        and isinstance(tx_nonce, int)
        and isinstance(confirmed_next_nonce, int)
        and tx_nonce < confirmed_next_nonce
    ):
        return {
            "state": STATE_REJECTED_DEFINITIVE,
            "do_not_resend": False,
            "atts": 0,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "ready_for_escrow_detect": False,
            "next_nonce": confirmed_next_nonce,
            "reject_code": "NONCE_SUPERSEDED",
            "reject_hint": (
                f"TxID not found on ledger (HTTP 404) and sender nonce already advanced to "
                f"next_nonce={confirmed_next_nonce} > tx_nonce={tx_nonce}; this packet can never execute."
            ),
        }

    # 6. Unknown outcome — strictly DO NOT RESEND
    return {
        "state": STATE_BROADCAST_UNKNOWN,
        "do_not_resend": True,
        "atts": 0,
        "quorum_k": k_quorum,
        "checkpoint_covered": False,
        "ready_for_escrow_detect": False,
    }


# ── Dual-Clock Effective Balance Calculator ──────────────────────────────────


def load_native_journal_entries(state_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    jdir = (state_dir or get_state_dir()) / "journal" / "native"
    if not jdir.exists():
        return []
    out = []
    for f in sorted(jdir.glob("*.json")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                out.append(d)
        except Exception:
            pass
    return out


def compute_effective_balance(
    address: str,
    addr_data: Dict[str, Any],
    *,
    k_quorum: int = DEFAULT_QUORUM_K,
    journal_entries: Optional[List[Dict[str, Any]]] = None,
    checkpoint_cutoff_ts: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Separate Checkpointed Snapshot Balance from Open-Window Final & Pending deltas in exact integer micros.
    Uses `height <= checkpoint_height` when present, AND `ts <= checkpoint_cutoff_ts` because
    `minepoa.com /api/explorer/address/<addr>` omits `height` on transfers — preventing double-counting
    already-checkpointed transfers on top of `balance`.
    Also accounts for local BROADCAST_UNKNOWN outgoing txs not yet visible on the explorer so the agent
    NEVER over-commits funds during REST degradation.
    """
    cp_bal_str = str(addr_data.get("balance") or "0.000000")
    cp_micros = parse_poa_to_micros(cp_bal_str, allow_zero=True)
    bal_as_of = addr_data.get("balance_as_of") if isinstance(addr_data.get("balance_as_of"), dict) else {}
    cp_height = bal_as_of.get("checkpoint_height")
    if cp_height is None:
        cp_height = addr_data.get("checkpoint_height")

    # Resolve cached checkpoint cutoff timestamp for this exact checkpoint_height if caller didn't pass one
    cutoff_ts = checkpoint_cutoff_ts
    if cutoff_ts is None and cp_height is not None:
        clk = _read_json(_checkpoint_clock_path(state_dir), {})
        if clk.get("height") == cp_height and isinstance(clk.get("anchored_at_ts"), int):
            cutoff_ts = clk["anchored_at_ts"]

    final_in = 0
    final_out = 0
    pending_in = 0
    pending_out = 0
    open_window_txs: List[Dict[str, Any]] = []
    ready_for_detect: List[Dict[str, Any]] = []
    seen_txids = set()

    raw_txs = addr_data.get("txs") if isinstance(addr_data.get("txs"), list) else []
    now_s = int(time.time())
    for t in raw_txs:
        if not isinstance(t, dict):
            continue
        tid = t.get("id")
        if tid:
            seen_txids.add(tid)
        if t.get("type") != "transfer":
            continue
        tx_height = t.get("height")
        tx_ts = t.get("ts") if isinstance(t.get("ts"), int) else None
        # Covered by snapshot already -> skip from open-window delta
        if isinstance(tx_height, int) and isinstance(cp_height, int) and tx_height <= cp_height:
            continue
        if isinstance(tx_height, int) and cp_height is None:
            continue
        if tx_height is None and isinstance(cutoff_ts, int) and isinstance(tx_ts, int) and tx_ts <= cutoff_ts:
            continue
        # Fail-safe when POAScan/checkpoint cutoff timestamp is temporarily unavailable (NODE_DEGRADED):
        # never double-count historical (>1h old) transfers on top of the snapshot balance.
        if tx_height is None and cutoff_ts is None and isinstance(tx_ts, int) and tx_ts <= (now_s - 3600):
            continue
        amt_raw = str(t.get("amount") or "").strip()
        if not amt_raw:
            continue
        try:
            micros = parse_poa_to_micros(amt_raw, allow_zero=True)
        except Exception:
            continue
        atts = t.get("atts") if isinstance(t.get("atts"), int) else 0
        is_final = bool(t.get("final") in (1, True) or atts >= k_quorum)
        is_out = t.get("from_addr") == address
        is_in = t.get("to_addr") == address
        memo = str(t.get("memo") or "")

        if is_out and not is_in:
            if is_final:
                final_out += micros
            else:
                pending_out += micros
        elif is_in and not is_out:
            if is_final:
                final_in += micros
            else:
                pending_in += micros

        tx_summary = {
            "txid": tid,
            "direction": "out" if is_out else ("in" if is_in else "other"),
            "amount_poa": format_micros_to_poa(micros),
            "atts": atts,
            "peer_final": is_final,
            "memo": memo,
            "ts": t.get("ts"),
        }
        open_window_txs.append(tx_summary)
        if is_out and is_final and memo.startswith("poadomains:"):
            ready_for_detect.append(
                {
                    "txid": tid,
                    "intent": memo.split("poadomains:", 1)[1],
                    "amount_poa": format_micros_to_poa(micros),
                    "atts": atts,
                }
            )

    # Reserve local BROADCAST_UNKNOWN / SUBMITTED outgoing txs not yet returned in explorer.
    # Deduplicate by nonce (at most one tx per nonce can ever spend; reserve the max amount per nonce).
    # Skip stale entries older than checkpoint cutoff (or >6h) so archived transfers never create phantom deductions.
    local_unseen_by_nonce: Dict[Any, Tuple[int, str]] = {}
    if journal_entries:
        for j in journal_entries:
            st = j.get("state") or j.get("status")
            if st in (STATE_REJECTED_DEFINITIVE, "REJECTED", STATE_CHECKPOINT_COVERED):
                continue
            body = j.get("body") if isinstance(j.get("body"), dict) else {}
            if body.get("from") != address:
                continue
            tid = j.get("txid")
            if tid and tid in seen_txids:
                continue
            created = int(j.get("created_at") or body.get("ts") or 0)
            if created:
                if isinstance(cutoff_ts, int) and created <= cutoff_ts:
                    continue
                if (now_s - created) > 6 * 3600:
                    continue
            try:
                m = parse_poa_to_micros(str(body.get("amount", "0")), allow_zero=True)
                nkey = body.get("nonce") if isinstance(body.get("nonce"), int) else (tid or secrets.token_hex(4))
                prev = local_unseen_by_nonce.get(nkey)
                if prev is None or m > prev[0]:
                    local_unseen_by_nonce[nkey] = (m, str(tid or ""))
            except Exception:
                pass
    local_unseen_out = sum(v[0] for v in local_unseen_by_nonce.values())
    local_unseen_txids = [v[1] for v in local_unseen_by_nonce.values() if v[1]]

    effective_micros = max(0, cp_micros + final_in - final_out - pending_out - local_unseen_out)

    return {
        "checkpoint_height": cp_height,
        "checkpointed_micros": cp_micros,
        "checkpointed_poa": format_micros_to_poa(cp_micros),
        "open_window_final_in_micros": final_in,
        "open_window_final_in_poa": format_micros_to_poa(final_in),
        "open_window_final_out_micros": final_out,
        "open_window_final_out_poa": format_micros_to_poa(final_out),
        "open_window_pending_in_micros": pending_in,
        "open_window_pending_in_poa": format_micros_to_poa(pending_in),
        "open_window_pending_out_micros": pending_out,
        "open_window_pending_out_poa": format_micros_to_poa(pending_out),
        "local_unseen_out_micros": local_unseen_out,
        "local_unseen_out_poa": format_micros_to_poa(local_unseen_out),
        "local_unseen_txids": local_unseen_txids,
        "effective_spendable_micros": effective_micros,
        "effective_spendable_poa": format_micros_to_poa(effective_micros),
        "open_window_tx_count": len(open_window_txs),
        "open_window_txs": open_window_txs[:10],
        "ready_for_escrow_detect": ready_for_detect,
    }


# ── Duplicate-Send Guard & Local Nonce Floor ─────────────────────────────────


def find_active_duplicate_transfer(
    from_addr: str,
    to_addr: str,
    amount_micros: int,
    memo: str,
    *,
    state_dir: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Return existing do_not_resend native tx matching (from, to, amount, memo), else None."""
    target_amt = format_micros_to_poa(amount_micros)
    for j in load_native_journal_entries(state_dir):
        st = j.get("state") or j.get("status")
        if st in (STATE_REJECTED_DEFINITIVE, "REJECTED", STATE_CHECKPOINT_COVERED):
            continue
        body = j.get("body") if isinstance(j.get("body"), dict) else {}
        if (
            body.get("from") == from_addr
            and body.get("to") == to_addr
            and body.get("amount") == target_amt
            and str(body.get("memo") or "") == str(memo or "")
        ):
            return {
                "txid": j.get("txid"),
                "state": st,
                "nonce": body.get("nonce"),
                "created_at": j.get("created_at"),
                "do_not_resend": True,
            }
    return None


def local_journal_next_nonce(
    from_addr: str,
    *,
    state_dir: Optional[Path] = None,
    max_unseen_age_s: Optional[int] = 900,
    now: Optional[float] = None,
) -> int:
    """
    Highest non-rejected local outgoing nonce + 1 for `from_addr` (0 if none).
    Confirmed states (`INCLUDED_OPEN_WINDOW`, `PEER_FINAL`, `CHECKPOINT_COVERED`) always count.
    Unconfirmed states (`BROADCAST_UNKNOWN`, `UNKNOWN`, `SUBMITTED`) only raise the floor while
    fresh (`<= max_unseen_age_s`, default 15m) so old dropped txs never permanently cause `bad nonce`.
    """
    now_s = int(now if now is not None else time.time())
    confirmed_states = {STATE_INCLUDED_OPEN_WINDOW, STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED}
    highest = 0
    for j in load_native_journal_entries(state_dir):
        st = j.get("state") or j.get("status")
        if st in (STATE_REJECTED_DEFINITIVE, "REJECTED"):
            continue
        body = j.get("body") if isinstance(j.get("body"), dict) else {}
        if body.get("from") != from_addr or not isinstance(body.get("nonce"), int):
            continue
        if st not in confirmed_states and max_unseen_age_s is not None:
            created = int(j.get("created_at") or body.get("ts") or 0)
            if created and (now_s - created) > max_unseen_age_s:
                continue
        highest = max(highest, body["nonce"])
    return highest + 1 if highest > 0 else 0


_BAD_NONCE_RE = re.compile(r"\bbad[\s_-]*nonce\s+\d+\s*\(\s*expected\s+(\d+)\s*\)", re.IGNORECASE)
_EXPECTED_NONCE_RE = re.compile(r"\bexpected\s+nonce\s+(\d+)\b", re.IGNORECASE)


def has_recent_local_nonce(
    from_addr: str,
    nonce: int,
    *,
    max_age_s: int = 120,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> bool:
    """Return True if a non-rejected local journal tx for `from_addr` used `nonce` within `max_age_s`."""
    now_s = int(now if now is not None else time.time())
    for j in load_native_journal_entries(state_dir):
        st = j.get("state") or j.get("status")
        if st in (STATE_REJECTED_DEFINITIVE, "REJECTED"):
            continue
        body = j.get("body") if isinstance(j.get("body"), dict) else {}
        if body.get("from") == from_addr and body.get("nonce") == nonce:
            created = int(j.get("created_at") or body.get("ts") or 0)
            if not created or (now_s - created) <= max_age_s:
                return True
    return False


def extract_bad_nonce_expected(resp: Any) -> Optional[int]:
    """
    Extract authoritative `next_nonce` from a definitive node `bad nonce X (expected Y)` rejection
    (supports both numeric `next_nonce` JSON field and text regex fallback).
    """
    if not isinstance(resp, dict):
        if isinstance(resp, str):
            m = _BAD_NONCE_RE.search(resp) or _EXPECTED_NONCE_RE.search(resp)
            if m:
                val = int(m.group(1))
                return val if val >= 1 else None
        return None
    err_blob = " ".join(str(resp.get(k) or "") for k in ("error", "code", "hint", "message"))
    nn = resp.get("next_nonce")
    if isinstance(nn, int) and not isinstance(nn, bool) and nn >= 1 and "nonce" in err_blob.lower():
        return nn
    m = _BAD_NONCE_RE.search(err_blob) or _EXPECTED_NONCE_RE.search(err_blob)
    if m:
        val = int(m.group(1))
        return val if val >= 1 else None
    return None


# ── Escrow Intent Cache & Exact-Payer Binding Pre-Check ──────────────────────


def _escrow_intents_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "escrow_intents.json"


def record_escrow_intent(
    intent_id: str,
    *,
    payer: str,
    escrow_address: str,
    amount_poa: str,
    state_dir: Optional[Path] = None,
) -> None:
    p = _escrow_intents_path(state_dir)
    data = _read_json(p, {"intents": {}})
    data["intents"][intent_id] = {
        "intent": intent_id,
        "payer": payer,
        "escrow_address": escrow_address,
        "amount_poa": amount_poa,
        "recorded_at": int(time.time()),
    }
    _atomic_write_json(p, data)


def verify_escrow_deposit_binding(
    *,
    from_addr: str,
    to_addr: str,
    amount_poa: str,
    memo: str,
    state_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Pre-check `memo: poadomains:<intent>` against cached intent (if known) and live escrow address
    so a large deposit NEVER triggers ESCROW_DEPOSIT_BINDING.
    """
    if not memo.startswith("poadomains:"):
        return True, "Not an escrow deposit memo"
    intent_id = memo.split("poadomains:", 1)[1].strip()
    if not intent_id:
        return False, "ESCROW_DEPOSIT_BINDING_PRECHECK: Empty intent ID after 'poadomains:'"

    cached = _read_json(_escrow_intents_path(state_dir), {"intents": {}}).get("intents", {}).get(intent_id)
    if isinstance(cached, dict):
        if cached.get("payer") and cached["payer"] != from_addr:
            return (
                False,
                f"ESCROW_DEPOSIT_BINDING_PRECHECK: Intent '{intent_id}' belongs to payer {cached['payer']}, "
                f"NOT {from_addr}. Sending from another wallet will fail ESCROW_DEPOSIT_BINDING.",
            )
        if cached.get("escrow_address") and cached["escrow_address"] != to_addr:
            return (
                False,
                f"ESCROW_DEPOSIT_BINDING_PRECHECK: Destination {to_addr} != expected escrow address {cached['escrow_address']}.",
            )
        if cached.get("amount_poa") and cached["amount_poa"] != amount_poa:
            return (
                False,
                f"ESCROW_DEPOSIT_BINDING_PRECHECK: Amount {amount_poa} POA != intent exact amount {cached['amount_poa']} POA.",
            )
    return True, "Escrow deposit binding verified"


# ── Checkpoint Clock & Stall Diagnostics ─────────────────────────────────────


def _checkpoint_clock_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "checkpoint_clock.json"


def _parse_iso_ts(val: Any) -> Optional[int]:
    if not isinstance(val, str) or not val:
        return None
    try:
        dt = datetime.datetime.fromisoformat(val.replace("Z", "+00:00"))
        return int(dt.timestamp())
    except Exception:
        return None


def classify_checkpoint_age(
    *,
    checkpoint_height: Optional[int],
    age_s: Optional[int],
    nominal_lag_s: int = DEFAULT_CHECKPOINT_LAG_S,
    grace_s: int = CHECKPOINT_STALL_GRACE_S,
) -> str:
    if checkpoint_height is None:
        return "NODE_DEGRADED"
    if age_s is None:
        return "UNKNOWN_AGE"
    if age_s > nominal_lag_s + grace_s:
        return "LAGGING_PAST_NOMINAL"
    return "HEALTHY"


PARAMS_CACHE_TTL_S = 3600


def _params_cache_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "params.json"


def _fetch_params_cached(state_dir: Optional[Path] = None, now_s: Optional[int] = None) -> Tuple[int, Any]:
    now_t = int(now_s if now_s is not None else time.time())
    p = _params_cache_path(state_dir)
    cached = _read_json(p, None)
    if isinstance(cached, dict) and isinstance(cached.get("fetched_at"), int):
        if now_t - cached["fetched_at"] < PARAMS_CACHE_TTL_S and isinstance(cached.get("data"), dict):
            return 200, cached["data"]
    c_pr, pr, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/params", timeout=8)
    if c_pr == 200 and isinstance(pr, dict):
        _atomic_write_json(p, {"fetched_at": now_t, "data": pr})
    return c_pr, pr


def inspect_checkpoint_health(
    *,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Fast parallel check of checkpoint_height, age vs `checkpoint_lag_seconds` (1800s),
    POAScan anchor timestamps (best-effort), and /api/epochs close-record health.
    """
    now_s = int(now if now is not None else time.time())
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_st = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/status", 10)
        f_pr = ex.submit(_fetch_params_cached, state_dir, now_s)
        f_ep = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/epochs", 8)
        f_anc = ex.submit(http_get_json_with_headers, POASCAN_ANCHORS_URL, 6)
        c_st, st, _ = f_st.result()
        c_pr, pr = f_pr.result()
        c_ep, ep, _ = f_ep.result()
        c_anc, anc, _ = f_anc.result()

    cp_height = st.get("checkpoint_height") if (c_st == 200 and isinstance(st, dict)) else None
    k_quorum = int(st.get("K") or (pr.get("K") if isinstance(pr, dict) else 0) or DEFAULT_QUORUM_K) if isinstance(st, dict) else DEFAULT_QUORUM_K
    nominal_lag_s = int(pr.get("checkpoint_lag_seconds") or DEFAULT_CHECKPOINT_LAG_S) if (c_pr == 200 and isinstance(pr, dict)) else DEFAULT_CHECKPOINT_LAG_S

    # Best-effort anchor timestamp from POAScan (gives exact anchor time even on first observation)
    anchored_at_ts: Optional[int] = None
    anchors_summary: Dict[str, Any] = {}
    if c_anc == 200:
        rows = anc if isinstance(anc, list) else (anc.get("anchors") if isinstance(anc, dict) else [])
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            chain_name = str(row.get("chain") or row.get("network") or "").lower()
            h_val = row.get("checkpoint_height") or row.get("height")
            ts_val = _parse_iso_ts(row.get("anchored_at") or row.get("created_at"))
            if chain_name and chain_name not in anchors_summary:
                anchors_summary[chain_name] = {"height": h_val, "anchored_at": row.get("anchored_at") or row.get("created_at")}
            if h_val == cp_height and ts_val is not None:
                anchored_at_ts = ts_val if anchored_at_ts is None else min(anchored_at_ts, ts_val)

    # Track checkpoint height + exact anchor cutoff locally for reuse across balance sweeps
    clock_path = _checkpoint_clock_path(state_dir)
    clock_data = _read_json(clock_path, {})
    if cp_height is not None:
        changed = False
        if clock_data.get("height") != cp_height:
            clock_data = {"height": cp_height, "first_seen_ts": now_s}
            changed = True
        if anchored_at_ts is not None and clock_data.get("anchored_at_ts") != anchored_at_ts:
            clock_data["anchored_at_ts"] = anchored_at_ts
            changed = True
        if changed:
            _atomic_write_json(clock_path, clock_data)

    # Compute age: prefer exact anchor timestamp for current checkpoint, else cached anchor, else local first_seen_ts
    effective_anchor_ts = anchored_at_ts or (
        clock_data.get("anchored_at_ts") if clock_data.get("height") == cp_height else None
    )
    age_source = "unknown"
    age_s: Optional[int] = None
    if isinstance(effective_anchor_ts, int):
        age_s = max(0, now_s - effective_anchor_ts)
        age_source = "poascan_anchor"
    elif isinstance(clock_data.get("first_seen_ts"), int) and clock_data.get("height") == cp_height:
        age_s = max(0, now_s - clock_data["first_seen_ts"])
        age_source = "local_observed_since"

    verdict = classify_checkpoint_age(
        checkpoint_height=cp_height,
        age_s=age_s,
        nominal_lag_s=nominal_lag_s,
    )
    epochs_present = False
    if c_ep == 200:
        if isinstance(ep, list):
            epochs_present = len(ep) > 0
        elif isinstance(ep, dict):
            for key in ("epochs", "records", "items"):
                if isinstance(ep.get(key), list) and len(ep[key]) > 0:
                    epochs_present = True
                    break

    return {
        "ok": c_st == 200,
        "verdict": verdict,
        "checkpoint_height": cp_height,
        "checkpoint_cutoff_ts": effective_anchor_ts if isinstance(effective_anchor_ts, int) else None,
        "checkpoint_age_s": age_s,
        "checkpoint_age_min": round(age_s / 60.0, 1) if age_s is not None else None,
        "age_source": age_source,
        "nominal_lag_s": nominal_lag_s,
        "nominal_lag_min": round(nominal_lag_s / 60.0, 1),
        "quorum_k": k_quorum,
        "epochs_closed": st.get("epochs_closed") if isinstance(st, dict) else None,
        "close_records_present": epochs_present,
        "open_window_txs": st.get("txs") if isinstance(st, dict) else None,
        "open_window_final": st.get("final") if isinstance(st, dict) else None,
        "anchors": anchors_summary,
        "as_of": st.get("as_of") if isinstance(st, dict) else None,
    }


# ── Escrow Protocol Pin-Drift Diagnostics ────────────────────────────────────


def _norm_hex64(val: Any) -> Optional[str]:
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    return s if _HEX64_RE.match(s) else None


def _short_hash(val: Optional[str]) -> str:
    if not val:
        return "unknown"
    return f"{val[:8]}…{val[-4:]}" if len(val) > 14 else val


def extract_escrow_hold_code(ec: Optional[Dict[str, Any]]) -> Optional[str]:
    """Extract canonical hold code (e.g. `ESCROW_PROTOCOL_CHANGED`) from `/v1/escrow/capabilities`."""
    if not isinstance(ec, dict):
        return None
    fr = ec.get("freshness") if isinstance(ec.get("freshness"), dict) else {}
    raw_code = str(fr.get("code") or ec.get("holdCode") or "").strip().upper()
    if raw_code:
        return raw_code
    reason = f"{ec.get('holdReason') or ''} {fr.get('reason') or ''}".lower()
    if "protocol pins do not match" in reason or "escrow_protocol_changed" in reason:
        return "ESCROW_PROTOCOL_CHANGED"
    if "network identity did not match" in reason or "escrow_node_chain" in reason:
        return "ESCROW_NODE_CHAIN"
    return None


def read_upstream_escrow_pins(
    mirror_dir: Optional[Path] = None,
    *,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read pinned `engine_sha256` / `params_sha256` from the synced `poa-domains` upstream mirror."""
    base = Path(mirror_dir) if mirror_dir is not None else ((state_dir or get_state_dir()) / "upstream" / "poa-domains")
    candidates = (
        (base / "wrangler.jsonc", _WRANGLER_ENGINE_RE, _WRANGLER_PARAMS_RE, "wrangler.jsonc"),
        (base / "cloudflare" / "escrow-network.ts", _TS_ENGINE_RE, _TS_PARAMS_RE, "cloudflare/escrow-network.ts"),
    )
    for path, eng_re, par_re, label in candidates:
        if not path.is_file():
            continue
        try:
            txt = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        m_eng = eng_re.search(txt)
        m_par = par_re.search(txt)
        eng = _norm_hex64(m_eng.group(1)) if m_eng else None
        par = _norm_hex64(m_par.group(1)) if m_par else None
        if eng or par:
            return {"engine": eng, "params": par, "source": label, "path": str(path)}
    return {"engine": None, "params": None, "source": None, "path": None}


def fetch_live_network_facts(timeout: float = 5.0) -> Tuple[int, Optional[Dict[str, Any]], str]:
    """Fetch live `engine_sha256` & `params_sha256` from `minepoa.com` network-facts endpoints."""
    urls = (
        f"{MINEPOA_BASE}/api/network-facts",
        f"{MINEPOA_BASE}/chain/{CHAIN_ID}/api/network-facts",
    )
    last_rc = 0
    for url in urls:
        rc, data, _ = http_request_json("GET", url, timeout=timeout)
        last_rc = rc
        if rc == 200 and isinstance(data, dict) and (data.get("engine_sha256") or data.get("params_sha256")):
            return rc, data, url
    return last_rc, None, urls[0]


def inspect_escrow_pin_drift(
    *,
    ec: Optional[Dict[str, Any]] = None,
    mirror_dir: Optional[Path] = None,
    state_dir: Optional[Path] = None,
    fetch_network: bool = True,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """
    Compare live `minepoa.com/api/network-facts` hashes against upstream `poa-domains` pinned hashes
    and `/v1/escrow/capabilities` `freshness.code`.

    Avoids false positives when the live Worker is already unheld (`held=False`) while a local git
    mirror has not pulled the latest pin commit yet (`mirror_stale_only=True`, `drifted=False`).
    """
    hold_code = extract_escrow_hold_code(ec)
    ec_held = bool(ec.get("held")) if isinstance(ec, dict) else False
    ec_live = bool(
        isinstance(ec, dict)
        and ec.get("enabled") is True
        and not ec.get("paused")
        and not ec_held
    )
    server_reported = bool(ec_held and hold_code in NON_RETRYABLE_HOLD_CODES)

    pins = read_upstream_escrow_pins(mirror_dir=mirror_dir, state_dir=state_dir)
    pinned_engine = pins.get("engine")
    pinned_params = pins.get("params")

    node_engine: Optional[str] = None
    node_params: Optional[str] = None
    facts_http: Optional[int] = None
    facts_source: Optional[str] = None
    should_fetch = bool(fetch_network and (server_reported or pinned_engine or pinned_params))
    if should_fetch:
        rc_f, facts, src_url = fetch_live_network_facts(timeout=timeout)
        facts_http = rc_f
        facts_source = src_url
        if isinstance(facts, dict):
            node_engine = _norm_hex64(facts.get("engine_sha256"))
            node_params = _norm_hex64(facts.get("params_sha256"))

    engine_match: Optional[bool] = (
        (node_engine == pinned_engine) if (node_engine and pinned_engine) else None
    )
    params_match: Optional[bool] = (
        (node_params == pinned_params) if (node_params and pinned_params) else None
    )
    mirror_vs_node_drift = (engine_match is False) or (params_match is False)
    mirror_stale_only = bool(mirror_vs_node_drift and ec_live)
    drifted = bool(server_reported or (mirror_vs_node_drift and not ec_live))

    code: Optional[str] = None
    if server_reported:
        code = hold_code
    elif drifted:
        code = "ESCROW_PROTOCOL_CHANGED"

    diff_parts: List[str] = []
    if engine_match is False:
        diff_parts.append(f"engine node {_short_hash(node_engine)} != pinned {_short_hash(pinned_engine)}")
    elif engine_match is True:
        diff_parts.append(f"engine ok {_short_hash(node_engine)}")
    if params_match is False:
        diff_parts.append(f"params node {_short_hash(node_params)} != pinned {_short_hash(pinned_params)}")
    elif params_match is True:
        diff_parts.append(f"params ok {_short_hash(node_params)}")

    if code == "ESCROW_NODE_CHAIN":
        summary = "Checkout held: public PoA chain identity did not match expected pin."
        detail = "; ".join(diff_parts) if diff_parts else str((ec or {}).get("holdReason") or summary)
    elif drifted:
        summary = "Checkout held: registry protocol pins do not match PoA network (redeploy required)."
        if engine_match is False or params_match is False:
            detail = f"{'; '.join(diff_parts)} — registry Worker redeploy required (retrying will not clear this hold)."
        elif server_reported and engine_match is True and params_match is True:
            detail = (
                f"live Worker still reports {code} while local mirror matches node "
                f"({'; '.join(diff_parts)}) — Worker redeploy may still be pending."
            )
        else:
            reason = str((ec or {}).get("holdReason") or "Network protocol pins do not match.").strip()
            detail = f"{reason} Registry Worker redeploy required (retrying will not clear this hold)."
    elif mirror_stale_only:
        summary = "Live checkout is unheld; local upstream mirror pins are behind live network."
        detail = f"Live Worker healthy, local mirror behind ({'; '.join(diff_parts)}) — run poa_self_update.py check."
    else:
        summary = "Protocol pins match PoA network." if (engine_match is True and params_match is True) else "No protocol pin drift detected."
        detail = "; ".join(diff_parts) if diff_parts else summary

    return {
        "checked": bool(server_reported or facts_http == 200 or pins.get("source")),
        "drifted": drifted,
        "code": code,
        "server_reported": server_reported,
        "mirror_vs_node_drift": mirror_vs_node_drift,
        "mirror_stale_only": mirror_stale_only,
        "engine_match": engine_match,
        "params_match": params_match,
        "node_engine": node_engine,
        "pinned_engine": pinned_engine,
        "node_params": node_params,
        "pinned_params": pinned_params,
        "pins_source": pins.get("source"),
        "facts_http": facts_http,
        "facts_source": facts_source,
        "summary": summary,
        "detail": detail,
    }


def extract_retry_after_seconds(resp: Any, headers: Optional[Dict[str, str]] = None, default: Optional[int] = None) -> Optional[int]:
    """Read `retry_after_seconds` from JSON body (`origin busy`) or HTTP `Retry-After` header."""
    if isinstance(resp, dict):
        ra = resp.get("retry_after_seconds")
        if isinstance(ra, (int, float)) and ra > 0:
            return int(round(ra))
    if isinstance(headers, dict):
        hdr = headers.get("retry-after") or headers.get("Retry-After")
        if hdr and str(hdr).strip().isdigit():
            val = int(str(hdr).strip())
            if val > 0:
                return val
    return default


# ── Background Tx Watch Queue ────────────────────────────────────────────────


def watch_queue_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "watch_queue.json"


def load_watch_queue(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    data = _read_json(watch_queue_path(state_dir), {"items": {}})
    if not isinstance(data, dict) or not isinstance(data.get("items"), dict):
        return {"items": {}}
    return data


def save_watch_queue(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write_json(watch_queue_path(state_dir), data)


def enqueue_tx_watch(
    *,
    txid: str,
    from_addr: str,
    to_addr: str,
    amount_poa: str,
    memo: str,
    wallet_alias: str,
    nonce: int,
    initial_state: str,
    quiet_watch: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    q = load_watch_queue(state_dir)
    intent_id = memo.split("poadomains:", 1)[1].strip() if memo.startswith("poadomains:") else None
    entry = {
        "txid": txid,
        "from_addr": from_addr,
        "to_addr": to_addr,
        "amount_poa": amount_poa,
        "memo": memo,
        "intent_id": intent_id,
        "wallet_alias": wallet_alias,
        "nonce": nonce,
        "state": initial_state,
        "do_not_resend": is_do_not_resend(initial_state),
        "quiet_watch": bool(quiet_watch),
        "notified_peer_final": False,
        "notified_checkpointed": False,
        "created_at": int(time.time()),
        "updated_at": int(time.time()),
    }
    q["items"][txid] = entry
    save_watch_queue(q, state_dir)
    return entry
