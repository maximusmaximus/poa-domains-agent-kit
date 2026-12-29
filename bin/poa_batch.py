#!/usr/bin/env python3
"""
poa_batch.py — Fast, Resumable, Pipelined Batch Engine for Multi-Domain Buys & Multi-Wallet Splits.

Replaces slow ad-hoc serial subprocess loops with direct in-process signing + pooled IPv4 HTTP:
1. `buy-many`: Runs independent wallets in pipelined waves (default wave size 6):
   - Creates intents & broadcasts deposits concurrently across distinct wallets (quiet_watch=True).
   - Waits ONCE per wave for K=5 peer finality via parallel address-explorer checks.
   - Runs detect -> buy-new -> optional list-sub -> owner verification concurrently per wave.
   - Emits clean, low-noise milestone updates (start, every N completed, hold pause/resume, final tally).
2. `split`: Funds N wallets sequentially from one source wallet using an in-memory monotonic nonce
   floor over the pooled IPv4 session (30 transfers in ~8s with zero stale-nonce HTTP 400s).

All mutations remain strictly gated behind `--dry-run` -> single HMAC `confirm_token` -> `--confirm`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from datetime import datetime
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
    verify_resume_record,
)
from poa_resume import (
    complete_resumable_job,
    load_resumable_job,
    persist_durable_input_file,
    register_resumable_job,
    resume_plans_dir,
    update_resumable_progress,
)
from poa_crypto import (
    format_micros_to_poa,
    parse_poa_to_micros,
    redact_secrets,
    sign_escrow_command,
    sign_native_transfer,
    sign_registry_intent,
)
from poa_domains_cli import (
    ESCROW_POST_TIMEOUT_S,
    POA_MIN_LISTING_PRICE_MICROS,
    RETRYABLE_HOLD_CODES,
    _save_journal,
    extract_intent_details,
    fetch_capabilities,
    fetch_escrow_available_micros,
    fetch_escrow_capabilities,
    fetch_registry_nonce,
    mcp_call,
    read_active_job,
    require_escrow_ready,
    rest_request,
)
from poa_http import (
    format_duration_short,
    format_escrow_state_human,
    format_eta,
    format_poa_human,
    short_id,
)
from poa_keys import (
    broadcast_native_transfer,
    fetch_address_state,
    fetch_transfer_context,
    load_wallet,
    resolve_address_or_alias,
)
from poa_notify import (
    INLINE_PRESETS,
    notify_process_completed,
    notify_process_failed,
    notify_process_progress,
    notify_process_started,
    send_or_edit_progress_card,
    send_preset,
    send_telegram,
    update_status_banner,
)
from poa_tx_guard import (
    EscrowProtocolDriftError,
    MINEPOA_BASE,
    NON_RETRYABLE_HOLD_CODES,
    extract_bad_nonce_expected,
    has_recent_local_nonce,
    http_get_json_with_headers,
    record_escrow_intent,
)

INLINE_APPROVAL_THRESHOLD_MICROS = 1_000_000_000  # 1,000 POA — require inline clarify buttons above this
ESCROW_CLOCK_SKEW_S = 90  # guard against slight local vs escrow clock skew


def _escrow_expiry(ec: Dict[str, Any], ttl_s: int) -> int:
    """
    Compute command expiry anchored on the escrow service's own clock (`freshness.asOf` /
    `checkedAt - staleAgeS`) rather than raw wall clock, capped safely inside the 1h acceptance window.
    """
    f = (ec or {}).get("freshness") or {}
    base: Optional[float] = None
    as_of = f.get("asOf")
    if isinstance(as_of, str) and as_of:
        try:
            base = datetime.fromisoformat(as_of.replace("Z", "+00:00")).timestamp()
        except ValueError:
            base = None
    if base is None:
        chk_ms = f.get("checkedAt")
        if isinstance(chk_ms, (int, float)) and chk_ms:
            age = (f.get("detail") or {}).get("staleAgeS") or 0
            base = (chk_ms / 1000.0) - float(age)
    if base is None:
        base = time.time()
    return max(int(base) + min(3300, int(ttl_s)), int(time.time()) + 120)


def _authorize_batch_run(args: argparse.Namespace, binding: Dict[str, Any]) -> Tuple[bool, str, str, bool]:
    """
    Verify EITHER a fresh one-shot `--confirm <pdt1_...>` token OR an HMAC-signed `--resume-job <id>`
    ticket created when the user originally confirmed this exact batch.
    Returns `(ok, code, msg, is_resumed)`.
    """
    resume_id = getattr(args, "resume_job", None)
    if resume_id:
        rec = load_resumable_job(resume_id)
        if not rec:
            return False, "RESUME_NOT_FOUND", f"No active resumable job '{resume_id}' found.", True
        ok, code, msg = verify_resume_record(rec, binding)
        return ok, code, msg, True
    ok, code, msg = verify_and_consume(args.confirm, binding)
    return ok, code, msg, False


def batches_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "batches"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _atomic_save(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".b_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)


def partition_into_waves(items: List[Dict[str, Any]], wave_size: int = 6) -> List[List[Dict[str, Any]]]:
    """
    Pack pending items into waves of up to `wave_size` where NO two items in the same wave
    share a wallet alias (guaranteeing zero same-wallet nonce collisions while maximizing speed).
    """
    remaining = list(items)
    waves: List[List[Dict[str, Any]]] = []
    limit = max(1, int(wave_size))
    while remaining:
        wave: List[Dict[str, Any]] = []
        used_wallets = set()
        next_rem: List[Dict[str, Any]] = []
        for it in remaining:
            w = it["wallet"]
            if len(wave) < limit and w not in used_wallets:
                wave.append(it)
                used_wallets.add(w)
            else:
                next_rem.append(it)
        waves.append(wave)
        remaining = next_rem
    return waves


def active_job_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "active_job.json"


def estimate_eta_seconds(
    *,
    started_at: float,
    completed_this_run: int,
    remaining_items: int,
    fallback_sec_per_item: float = 15.0,
    now: Optional[float] = None,
) -> float:
    """Estimate remaining seconds from observed run throughput (with sane cold-start fallback)."""
    if remaining_items <= 0:
        return 0.0
    elapsed = max(0.0, (now if now is not None else time.time()) - float(started_at))
    if completed_this_run > 0 and elapsed >= 1.0:
        rate = elapsed / float(completed_this_run)
        return rate * float(remaining_items)
    return float(remaining_items) * float(fallback_sec_per_item)


def write_active_job(
    *,
    job: str,
    status: str,
    done: int,
    total: int,
    step: str = "",
    started_at: float,
    eta_s: Optional[float] = None,
    failed: int = 0,
    batch_id: str = "",
    hold_reason: str = "",
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    now = time.time()
    eta_human = format_eta(eta_s) if (status == "running" and eta_s is not None) else ""
    rec: Dict[str, Any] = {
        "job": job,
        "batch_id": batch_id,
        "status": status,
        "done": int(done),
        "total": int(total),
        "failed": int(failed),
        "step": step,
        "started_at": int(started_at),
        "updated_at": int(now),
        "elapsed_s": int(max(0, now - started_at)),
        "elapsed_human": format_duration_short(now - started_at),
        "eta_s": int(round(eta_s)) if eta_s is not None else None,
        "eta_human": eta_human,
    }
    if hold_reason:
        rec["hold_reason"] = hold_reason
    try:
        _atomic_save(active_job_path(state_dir), rec)
    except Exception:
        pass
    if status not in ("running", "paused_hold") and state_dir is None:
        try:
            sb = get_state_dir() / "status_banner.json"
            if sb.exists():
                cur_sb = json.loads(sb.read_text(encoding="utf-8"))
                if isinstance(cur_sb, dict) and (cur_sb.get("sections") or {}).get("batch"):
                    update_status_banner(clear_section="batch")
        except Exception:
            pass
    return rec


def _check_cooperative_control(
    *,
    job: str,
    batch_id: str,
    done: int,
    total: int,
    failed: int,
    started_at: float,
    notify: bool,
) -> Optional[str]:
    """
    Honor user cooperative `pause` / `stop` signals cleanly at wave/item boundaries.
    Returns `"pause"` or `"stop"` when the caller should exit cleanly (0), or `None` to continue.
    """
    try:
        import poa_jobs

        ctrl_act = str(poa_jobs.read_job_control().get("action") or "run")
        if ctrl_act not in ("pause", "stop"):
            return None
        st_lbl = "paused_hold" if ctrl_act == "pause" else "partial"
        step_lbl = "paused by user" if ctrl_act == "pause" else "stopped by user"
        write_active_job(
            job=job,
            batch_id=batch_id,
            status=st_lbl,
            done=done,
            total=total,
            step=step_lbl,
            started_at=started_at,
            failed=failed,
        )
        if ctrl_act == "stop":
            poa_jobs.set_job_control("run")
            complete_resumable_job(batch_id, status="partial", done=done, total=total, failed=failed)
        if notify:
            send_or_edit_progress_card(
                f"{'⏸ ' + job + ' paused' if ctrl_act == 'pause' else '⏹ ' + job + ' stopped'}: {done}/{total} done.",
                inline_rows=INLINE_PRESETS["job-paused" if ctrl_act == "pause" else "post"],
            )
        print(json.dumps({"ok": True, "control": ctrl_act, "done": done, "total": total, "failed": failed}, indent=2))
        return ctrl_act
    except Exception:
        return None


def _wait_escrow_live(notify: bool = False, max_wait_s: int = 7200, *, job_ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Block politely until poadomains.link escrow is enabled, unpaused, and unheld."""
    started = time.time()
    notified_hold = False
    while True:
        try:
            ec = fetch_escrow_capabilities()
            if ec.get("enabled") and not ec.get("paused") and not ec.get("held"):
                if notified_hold and notify:
                    prog = f" ({job_ctx['done']}/{job_ctx['total']})" if job_ctx else ""
                    lbl = str(job_ctx["job"]) if job_ctx else "Orders"
                    update_status_banner(
                        section="batch",
                        headline=f"⏳ {lbl}{prog}",
                        detail=f"Resumed{prog}",
                        severity=1,
                    )
                return ec
            if ec.get("enabled") and not ec.get("paused") and ec.get("held"):
                # Fast-fail immediately on deterministic pin/chain mismatch (redeploy required; waiting won't clear it).
                require_escrow_ready(ec, allow_transient_hold=True)
            reason = str(ec.get("holdReason") or "network hold").strip()
            if job_ctx:
                write_active_job(
                    job=job_ctx["job"],
                    status="paused_hold",
                    done=job_ctx["done"],
                    total=job_ctx["total"],
                    step="waiting on hold",
                    started_at=job_ctx["started_at"],
                    failed=job_ctx.get("failed", 0),
                    batch_id=job_ctx.get("batch_id", ""),
                    hold_reason=reason,
                )
            if not notified_hold and notify:
                prog = f" ({job_ctx['done']}/{job_ctx['total']})" if job_ctx else ""
                update_status_banner(
                    section="batch",
                    headline=f"⏳ Store checkout paused{prog} · resuming automatically",
                    detail=f"Waiting on store pause{prog}",
                    severity=2,
                )
                notified_hold = True
        except EscrowProtocolDriftError as drift_err:
            if job_ctx:
                write_active_job(
                    job=job_ctx["job"],
                    status="paused_hold",
                    done=job_ctx["done"],
                    total=job_ctx["total"],
                    step="paused: registry pin update needed",
                    started_at=job_ctx["started_at"],
                    failed=job_ctx.get("failed", 0),
                    batch_id=job_ctx.get("batch_id", ""),
                    hold_reason=str((drift_err.drift or {}).get("summary") or drift_err)[:160],
                )
            if notify:
                prog = f" ({job_ctx['done']}/{job_ctx['total']})" if job_ctx else ""
                update_status_banner(
                    section="batch",
                    headline=f"⛔ Store paused{prog} · registry update needed",
                    detail=f"Paused awaiting pin update{prog}",
                    severity=3,
                )
            raise
        except Exception:
            if not notified_hold and notify:
                update_status_banner(
                    section="batch",
                    headline="🟡 Store briefly unreachable · retrying automatically",
                    detail="Waiting for store to respond",
                    severity=2,
                )
                notified_hold = True
        if time.time() - started > max_wait_s:
            raise RuntimeError("Escrow remained unavailable/held past batch wait ceiling.")
        time.sleep(45)


def _is_retryable_escrow_error(rc: int, resp: Any) -> bool:
    """Return True only for transient transport/hold/node errors that are safe to retry idempotently."""
    if isinstance(resp, dict):
        code = str(resp.get("code") or "")
        if code == "ESCROW_COMMAND_EXPIRY":
            return True
        if code in NON_RETRYABLE_HOLD_CODES or resp.get("retryable_by_wait") is False:
            return False
        if code in RETRYABLE_HOLD_CODES:
            return True
    if rc in (0, 408, 429, 500, 502, 503, 504):
        return True
    if isinstance(resp, dict) and resp.get("retryable") is True:
        return True
    return False


def _submit_escrow_inproc(
    wallet: Dict[str, Any],
    ec: Dict[str, Any],
    action: str,
    params: Dict[str, Any],
    *,
    route: str = "/v1/escrow/command",
    timeout: int = ESCROW_POST_TIMEOUT_S,
    envelope: Optional[Dict[str, Any]] = None,
    entry_id: Optional[str] = None,
    expires_ttl_s: int = 1800,
) -> Tuple[int, Any, str]:
    if envelope is not None and entry_id is not None:
        env = envelope
    else:
        idem_key = f"b_{action}_{secrets.token_hex(10)}"
        env = sign_escrow_command(
            wallet["privkey"],
            registry_id=ec["registryId"],
            action=action,
            params=params,
            expires=_escrow_expiry(ec, max(900, int(expires_ttl_s))),
            idempotency_key=idem_key,
        )
        entry_id = f"batch_{idem_key}"
    jrec = {
        "entry_id": entry_id,
        "kind": "escrow_command",
        "action": action,
        "status": "UNKNOWN",
        "created_at": int(time.time()),
        "endpoint": route,
        "envelope": env,
    }
    _save_journal(entry_id, jrec)
    rc, resp = rest_request("POST", route, body=env, timeout=timeout)
    jrec["http_status"] = rc
    jrec["response"] = resp
    accepted = resp.get("accepted") if isinstance(resp, dict) else None
    jrec["status"] = "SUCCEEDED" if 200 <= rc < 300 else ("REJECTED" if (accepted is False or (400 <= rc < 500 and accepted != "unknown")) else "UNKNOWN")
    _save_journal(entry_id, jrec)
    return rc, resp, entry_id


def _submit_escrow_with_retry(
    wallet: Dict[str, Any],
    ec: Dict[str, Any],
    action: str,
    params: Dict[str, Any],
    *,
    route: str = "/v1/escrow/command",
    timeout: int = ESCROW_POST_TIMEOUT_S,
    wait_hold_s: int = 1800,
    max_attempts: int = 6,
    notify: bool = False,
    job_ctx: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Any, str, Dict[str, Any]]:
    """
    Idempotently submit an escrow command/intent with automatic hold-waiting and retry on
    transient HTTP 0/408/429/500/502/503/504, ESCROW_NODE_HTTP, and ESCROW_NETWORK_HELD.
    Reuses the EXACT SAME signed envelope + idempotency_key across retries so Durable Objects
    deduplicate safely and NEVER double-credit or double-spend.
    """
    idem_key = f"b_{action}_{secrets.token_hex(10)}"
    # Escrow rejects any command whose expiry is > 1h past its network reading, so cap at 3300s.
    ttl_s = min(3300, max(900, int(wait_hold_s) + 600))
    env = sign_escrow_command(
        wallet["privkey"],
        registry_id=ec["registryId"],
        action=action,
        params=params,
        expires=_escrow_expiry(ec, ttl_s),
        idempotency_key=idem_key,
    )
    entry_id = f"batch_{idem_key}"
    deadline = time.time() + max(60, int(wait_hold_s))
    last_rc, last_resp = 0, {"error": "unattempted"}

    for attempt in range(1, max(1, int(max_attempts)) + 1):
        rc, resp, eid = _submit_escrow_inproc(
            wallet,
            ec,
            action,
            params,
            route=route,
            timeout=timeout,
            envelope=env,
            entry_id=entry_id,
        )
        last_rc, last_resp, entry_id = rc, resp, eid
        if 200 <= rc < 300:
            return rc, resp, entry_id, ec
        err_code = str(resp.get("code") or "") if isinstance(resp, dict) else ""
        is_hold_like = err_code in RETRYABLE_HOLD_CODES or err_code == "ESCROW_HELD" or rc in (409, 503)
        if not _is_retryable_escrow_error(rc, resp):
            return rc, resp, entry_id, ec
        remaining = int(deadline - time.time())
        if attempt >= max_attempts or remaining <= 10:
            if is_hold_like:
                try:
                    probe_ec = fetch_escrow_capabilities()
                except Exception:
                    probe_ec = None
                if isinstance(probe_ec, dict) and probe_ec.get("enabled") and not probe_ec.get("paused") and probe_ec.get("held"):
                    require_escrow_ready(probe_ec, allow_transient_hold=True)
            return rc, resp, entry_id, ec

        if is_hold_like:
            try:
                ec = _wait_escrow_live(notify=notify, max_wait_s=min(remaining, 300), job_ctx=job_ctx)
            except EscrowProtocolDriftError:
                raise
            except Exception:
                pass
            time.sleep(min(20, 4 * attempt))
        else:
            time.sleep(min(25, 6 * attempt))

        # Only re-sign if command expired / is near expiry AND server definitively rejected with accepted=False
        exp_ts = int(((env.get("command") or {}).get("expires") or 0))
        if err_code == "ESCROW_COMMAND_EXPIRY" or (
            exp_ts and (exp_ts - int(time.time())) < 120 and isinstance(resp, dict) and resp.get("accepted") is False
        ):
            idem_key = f"b_{action}_{secrets.token_hex(10)}"
            env = sign_escrow_command(
                wallet["privkey"],
                registry_id=ec["registryId"],
                action=action,
                params=params,
                expires=_escrow_expiry(ec, ttl_s),
                idempotency_key=idem_key,
            )
            entry_id = f"batch_{idem_key}"

    return last_rc, last_resp, entry_id, ec


def _extract_bad_nonce_expected(resp: Any) -> Optional[int]:
    """Extract authoritative `next_nonce` from a definitive node `bad nonce X (expected Y)` rejection."""
    return extract_bad_nonce_expected(resp)


def _find_existing_tx_by_memo(
    from_addr: str,
    to_addr: str,
    amount_poa: str,
    memo: str,
) -> Optional[str]:
    """Check address explorer for an already-included tx matching exact (from, to, amount, memo)."""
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


def _broadcast_with_nonce_heal(
    wallet: Dict[str, Any],
    alias: str,
    *,
    to_address: str,
    amount_poa: str,
    memo: str,
    nonce: int,
    cutoff: int,
    parents: List[str],
    quiet_watch: bool = True,
) -> Tuple[Dict[str, Any], str, int]:
    """
    Sign & broadcast a native transfer; on definitive `bad nonce` rejection with an authoritative
    `next_nonce`, safely self-heal ONCE without ever risking a double-spend.
    """
    ts = max(int(time.time()), int(cutoff) + 1)
    signed, txid = sign_native_transfer(
        wallet["privkey"],
        to_address=to_address,
        amount_poa=amount_poa,
        nonce=nonce,
        ts=ts,
        parents=parents,
        memo=memo,
    )
    res = broadcast_native_transfer(signed, txid, wallet_alias=alias, quiet_watch=quiet_watch)
    if res.get("status") != "REJECTED":
        return res, txid, nonce

    expected = _extract_bad_nonce_expected(res.get("response"))
    if expected is None or expected == nonce:
        return res, txid, nonce

    # If the chain nonce advanced past our attempt, verify our exact memo wasn't already included
    if expected > nonce and memo:
        existing = _find_existing_tx_by_memo(wallet["address"], to_address, amount_poa, memo)
        if existing:
            return {"ok": True, "status": "ALREADY_ON_CHAIN", "state": "INCLUDED_OPEN_WINDOW", "txid": existing}, existing, expected - 1

    # Guard against stepping down into a slot occupied by a recent non-rejected local tx
    if expected < nonce and has_recent_local_nonce(wallet["address"], expected, max_age_s=120):
        return res, txid, nonce

    # Definitive REJECTED (0 POA spent by rejected packet) -> safely re-sign once with authoritative next_nonce
    ts2 = max(int(time.time()), int(cutoff) + 1, ts + 1)
    signed2, txid2 = sign_native_transfer(
        wallet["privkey"],
        to_address=to_address,
        amount_poa=amount_poa,
        nonce=expected,
        ts=ts2,
        parents=parents,
        memo=memo,
    )
    res2 = broadcast_native_transfer(signed2, txid2, wallet_alias=alias, quiet_watch=quiet_watch)
    return res2, txid2, expected


def _inspect_domain_quote(name: str, signer: str) -> Dict[str, Any]:
    """
    Query live `quote_domain` and accurately handle BOTH `ok=True` and explicit MCP error codes
    (`RESERVED_NAME`, `UNSUPPORTED_NAME`, `INVALID_NAME`, etc.). Never treat rejected quotes as available!
    """
    q = mcp_call("quote_domain", {"name": name})
    qd = q.get("data") if isinstance(q.get("data"), dict) else {}
    if not q.get("ok"):
        code = str(qd.get("code") or "")
        if code or qd.get("accepted") is False:
            return {
                "available": False,
                "reason": code or "REJECTED",
                "message": str(qd.get("message") or ""),
                "name": name,
            }
        return {"available": None, "reason": "QUOTE_TRANSIENT_ERROR", "name": name}
    if not qd:
        return {"available": None, "reason": "EMPTY_QUOTE", "name": name}
    if not qd.get("available"):
        reason = "ALREADY_OWNED" if qd.get("owner") else str(qd.get("blockedBy") or qd.get("code") or "RESERVED_OR_UNAVAILABLE")
        return {
            "available": False,
            "reason": reason,
            "owner": qd.get("owner"),
            "name": str(qd.get("name") or name),
        }
    return {
        "available": True,
        "name": str(qd.get("name") or name),
        "poa_price": qd.get("poaPrice"),
        "tier": qd.get("tier"),
    }


def _extract_intent_id(resp: Any) -> Optional[str]:
    iid, _ = extract_intent_details(resp)
    return iid


def _wait_wave_finality(
    wave_recs: List[Dict[str, Any]],
    *,
    k_quorum: int = 5,
    max_wait_s: int = 240,
) -> None:
    """Wait once for all deposits in a wave to reach K=5 peer finality via parallel address explorer reads."""
    deadline = time.time() + max_wait_s
    while time.time() < deadline:
        pending = [r for r in wave_recs if r.get("deposit_txid") and not r.get("deposit_final") and not r.get("failed")]
        if not pending:
            return

        def _check_one(rec: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
            addr = rec["wallet_address"]
            txid = rec["deposit_txid"]
            c, data, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{addr}", timeout=8)
            if c == 200 and isinstance(data, dict):
                for t in data.get("txs") or []:
                    if isinstance(t, dict) and t.get("id") == txid:
                        atts = t.get("atts") if isinstance(t.get("atts"), int) else 0
                        if t.get("final") in (1, True) or atts >= k_quorum:
                            return rec, True
            return rec, False

        with ThreadPoolExecutor(max_workers=min(8, len(pending))) as ex:
            for rec, is_fin in ex.map(_check_one, pending):
                if is_fin:
                    rec["deposit_final"] = True

        if all(r.get("deposit_final") or r.get("failed") or not r.get("deposit_txid") for r in wave_recs):
            return
        time.sleep(15)


def _phase_intent_and_deposit(
    item: Dict[str, Any],
    rec: Dict[str, Any],
    ec: Dict[str, Any],
    *,
    is_domain: bool = True,
    wait_hold_s: int = 1800,
    stagger_s: float = 0.0,
) -> None:
    if stagger_s > 0:
        time.sleep(stagger_s)
    alias, wallet = load_wallet(item["wallet"])
    rec["wallet_address"] = wallet["address"]
    price_poa = item["price_poa"]
    price_micros = parse_poa_to_micros(price_poa, allow_zero=False)
    escrow_addr = ec["address"]
    deposit_poa = price_poa

    if is_domain:
        name = item["name"]
        # Pre-check 1: Skip deposit & mint if this wallet already owns the domain
        if not rec.get("bought"):
            chk = mcp_call("resolve_domain", {"name": name})
            deed = ((chk.get("data") or {}).get("deed") or {}) if chk.get("ok") else {}
            if deed and deed.get("owner") == wallet["address"]:
                rec["bought"] = True
                rec["detected"] = True
                return
            if deed and deed.get("owner"):
                rec["failed"] = f"already owned by {short_id(str(deed.get('owner')))}"
                return
            # Pre-check 2: Refuse to deposit POA for reserved, unsupported, or unavailable names
            qinfo = _inspect_domain_quote(name, wallet["address"])
            if qinfo.get("available") is False:
                rec["failed"] = f"unavailable before deposit ({qinfo.get('reason')})"
                return

        # Pre-check 3: Reuse already-credited escrow POA (full skip OR exact shortfall top-up!)
        if not rec.get("detected") and not rec.get("deposit_txid"):
            avail = fetch_escrow_available_micros(wallet, ec)
            if avail >= price_micros:
                rec["detected"] = True
                rec["reused_escrow_credit"] = True
                return
            if avail > 0:
                shortfall_micros = price_micros - avail
                deposit_poa = format_micros_to_poa(shortfall_micros)
                rec["deposit_shortfall_poa"] = deposit_poa

    # Step 1: Create deposit intent (with idempotent hold/503/timeout retry!)
    if not rec.get("intent") and not rec.get("detected"):
        rc, resp, _, ec = _submit_escrow_with_retry(
            wallet,
            ec,
            "intent",
            {"amount": deposit_poa},
            route="/v1/escrow/intent",
            wait_hold_s=wait_hold_s,
        )
        if not (200 <= rc < 300):
            rec["failed"] = f"intent HTTP {rc}: {redact_secrets(str(resp)[:160])}"
            return
        iid, esc_from_resp = extract_intent_details(resp, fallback_escrow_addr=escrow_addr)
        if not iid:
            rec["failed"] = f"intent missing id: {redact_secrets(str(resp)[:160])}"
            return
        rec["intent"] = iid
        rec["deposit_amount_poa"] = deposit_poa
        record_escrow_intent(iid, payer=wallet["address"], escrow_address=esc_from_resp or escrow_addr, amount_poa=deposit_poa)

    # Step 2: Native deposit from exact same wallet (with safe bad-nonce self-heal!)
    if not rec.get("deposit_txid") and not rec.get("detected"):
        dep_amt = str(rec.get("deposit_amount_poa") or deposit_poa)
        ctx = fetch_transfer_context(wallet["address"])
        res, txid, used_nonce = _broadcast_with_nonce_heal(
            wallet,
            alias,
            to_address=escrow_addr,
            amount_poa=dep_amt,
            memo=f"poadomains:{rec['intent']}",
            nonce=int(ctx["next_nonce"]),
            cutoff=int(ctx["cutoff"]),
            parents=ctx["parents"],
            quiet_watch=True,
        )
        if res.get("status") == "REJECTED":
            rec["failed"] = f"deposit rejected: {redact_secrets(str(res.get('response'))[:160])}"
            return
        rec["deposit_txid"] = txid
        rec["deposit_nonce"] = used_nonce


def _phase_detect_buy_list(
    item: Dict[str, Any],
    rec: Dict[str, Any],
    caps: Dict[str, Any],
    ec: Dict[str, Any],
    *,
    wait_hold_s: int = 1800,
    stagger_s: float = 0.0,
) -> None:
    if rec.get("failed"):
        return
    if stagger_s > 0:
        time.sleep(stagger_s)
    alias, wallet = load_wallet(item["wallet"])
    name = item["name"]
    price_poa = item["price_poa"]
    price_micros = parse_poa_to_micros(price_poa, allow_zero=False)

    # Step 3: Detect deposit (with idempotent retry on transient hold/503/timeout)
    if not rec.get("detected"):
        if not rec.get("deposit_final"):
            rec["failed"] = "deposit not final within wave window (safe to resume)"
            return
        rc, resp, _, ec = _submit_escrow_with_retry(
            wallet,
            ec,
            "detect",
            {"intent": rec["intent"], "txid": rec["deposit_txid"]},
            wait_hold_s=wait_hold_s,
        )
        if 200 <= rc < 300:
            rec["detected"] = True
        else:
            err_code = str(resp.get("code") or "") if isinstance(resp, dict) else ""
            rec["failed"] = f"detect HTTP {rc} ({err_code or redact_secrets(str(resp)[:120])})"
            return

    # Step 4: Mint new domain (fetches exact registry nonce — supports both `nonce` and `nextNonce`!)
    if not rec.get("bought"):
        w_res = mcp_call("build_metadata_witness", {"name": name, "description": item.get("description") or f"PoA Domains: {name}"})
        if not w_res.get("ok") or not isinstance(w_res.get("data"), dict):
            rec["failed"] = f"metadata witness failed: {w_res}"
            return
        metadata = w_res["data"]

        bought_ok = False
        last_err = ""
        for _ in range(4):
            nonce = fetch_registry_nonce(wallet["address"])
            now_s = int(time.time())
            reg_packet, intent_id = sign_registry_intent(
                wallet["privkey"],
                capabilities=caps,
                action="issueFromTreasury",
                params={
                    "name": name,
                    "asset": "POA",
                    "price": str(price_micros),
                    "expectedDeedId": None,
                    "expectedVersion": 0,
                    "metadata": metadata,
                },
                nonce=nonce,
                not_before=now_s - 60,
                deadline=now_s + max(1800, wait_hold_s + 600),
                max_total="0",
                max_network_fee="0",
            )
            rc, resp, _, ec = _submit_escrow_with_retry(
                wallet,
                ec,
                "issue",
                {"name": name, "amount": price_poa, "registration": reg_packet},
                timeout=ESCROW_POST_TIMEOUT_S,
                wait_hold_s=wait_hold_s,
            )
            if 200 <= rc < 300:
                rec["bought"] = True
                rec["buy_intent_id"] = intent_id
                bought_ok = True
                break
            err_code = str(resp.get("code") if isinstance(resp, dict) else rc)
            reg_code = str(resp.get("registryCode") or "") if isinstance(resp, dict) else ""
            full_code = f"{err_code}:{reg_code}" if reg_code else err_code
            last_err = f"buy HTTP {rc} ({full_code})"
            if err_code in ("NONCE", "ESCROW_UNALIGNED_CUT") or reg_code in ("NONCE", "BAD_NONCE"):
                time.sleep(2)
                continue
            break
        if not bought_ok:
            # Verify whether it landed despite an error
            chk = mcp_call("resolve_domain", {"name": name})
            deed_owner = ((chk.get("data") or {}).get("deed") or {}).get("owner")
            if deed_owner == wallet["address"]:
                rec["bought"] = True
            else:
                rec["failed"] = last_err
                return

    # Step 5: Optional subdomain listing (with idempotent retry on transient hold/503/timeout)
    sub_price = item.get("list_sub_price")
    if sub_price and not rec.get("listed"):
        sub_poa = format_micros_to_poa(parse_poa_to_micros(str(sub_price), allow_zero=False))
        rc, resp, _, ec = _submit_escrow_with_retry(
            wallet,
            ec,
            "list-sub",
            {"parent": name, "price": sub_poa},
            wait_hold_s=wait_hold_s,
        )
        if 200 <= rc < 300:
            rec["listed"] = True
            rec["list_sub_price"] = sub_poa
        else:
            rec["failed"] = f"list-sub HTTP {rc}: {redact_secrets(str(resp)[:140])}"
            return

    rec["done"] = True
    rec.pop("failed", None)


def cmd_buy_many(args: argparse.Namespace) -> int:
    raw_items = json.loads(Path(args.plan_file).read_text(encoding="utf-8"))
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("Plan file must be a non-empty JSON list of {name, wallet, [price], [list_sub_price]}")

    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=False)
    ec = fetch_escrow_capabilities()
    caps = fetch_capabilities()
    std_price = str(ec.get("newNameCheckout", {}).get("prices", {}).get("standard", "100.000000"))
    wait_hold_s = max(60, int(getattr(args, "wait_hold", 1800) or 1800))

    # Resolve wallets first
    resolved_rows: List[Tuple[Dict[str, Any], str, Dict[str, Any]]] = []
    for row in raw_items:
        if not isinstance(row, dict) or not row.get("name") or not row.get("wallet"):
            raise ValueError(f"Invalid plan row (needs name & wallet): {row}")
        alias, w = load_wallet(row["wallet"])
        resolved_rows.append((row, alias, w))

    # Preflight quote all names in parallel (catches RESERVED_NAME / UNSUPPORTED_NAME & resolves 100 vs 1,000 POA tiers!)
    def _quote_row(tup: Tuple[Dict[str, Any], str, Dict[str, Any]]) -> Dict[str, Any]:
        row, _, w = tup
        return _inspect_domain_quote(str(row["name"]).strip(), w["address"])

    with ThreadPoolExecutor(max_workers=min(4, len(resolved_rows))) as ex:
        quotes = list(ex.map(_quote_row, resolved_rows))

    # Validate wallets, prices, and compute exact total cap
    normalized: List[Dict[str, Any]] = []
    unavailable: List[Dict[str, str]] = []
    total_micros = 0
    for (row, alias, w), qinfo in zip(resolved_rows, quotes):
        raw_name = str(row["name"]).strip()
        canonical_name = str(qinfo.get("name") or raw_name).strip()
        if qinfo.get("available") is False:
            unavailable.append({"name": raw_name, "reason": str(qinfo.get("reason") or "unavailable")})
        live_price = qinfo.get("poa_price")
        if row.get("price"):
            p_micros = parse_poa_to_micros(str(row["price"]), allow_zero=False)
            if live_price:
                live_micros = parse_poa_to_micros(str(live_price), allow_zero=False)
                if p_micros < live_micros:
                    raise ValueError(
                        f"PRICE_MISMATCH: '{canonical_name}' requires {format_poa_human(str(live_price))} POA "
                        f"({qinfo.get('tier') or 'live'} tier), but plan specifies {format_poa_human(format_micros_to_poa(p_micros))} POA."
                    )
        else:
            price_raw = live_price or std_price
            p_micros = parse_poa_to_micros(str(price_raw), allow_zero=False)

        total_micros += p_micros
        entry: Dict[str, Any] = {
            "name": canonical_name,
            "wallet": alias,
            "wallet_address": w["address"],
            "price_poa": format_micros_to_poa(p_micros),
            "price_micros": p_micros,
        }
        if qinfo.get("tier"):
            entry["tier"] = str(qinfo["tier"])
        if row.get("list_sub_price"):
            sub_m = parse_poa_to_micros(str(row["list_sub_price"]), allow_zero=False)
            if sub_m < POA_MIN_LISTING_PRICE_MICROS:
                raise ValueError(f"ESCROW_RESERVE: list_sub_price for {entry['name']} must be >= 100.000000 POA")
            entry["list_sub_price"] = format_micros_to_poa(sub_m)
        if row.get("description"):
            entry["description"] = str(row["description"])
        normalized.append(entry)

    if total_micros > cap_micros:
        raise ValueError(
            f"BATCH_CAP_EXCEEDED: {len(normalized)} domains require {format_poa_human(format_micros_to_poa(total_micros))} POA, "
            f"exceeding cap {format_poa_human(format_micros_to_poa(cap_micros))} POA."
        )

    binding = canonical_binding(
        op="batch_buy_many",
        wallet_alias="multi",
        actor=normalized[0]["wallet_address"],
        target=f"{len(normalized)}_domains",
        amount_micros=total_micros,
        params={"items": [[x["name"], x["wallet"], x["price_poa"], x.get("list_sub_price")] for x in normalized]},
    )

    if args.dry_run or (not args.confirm and not getattr(args, "resume_job", None)):
        needs_inline = total_micros > INLINE_APPROVAL_THRESHOLD_MICROS
        tok = mint_token(
            binding,
            ttl_s=900 if needs_inline else 300,
            summary=f"Batch buy {len(normalized)} domains ({format_poa_human(format_micros_to_poa(total_micros))} POA)",
        )
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script="poa_batch.py",
            argv=[
                "buy-many",
                "--plan-file", str(Path(args.plan_file).resolve()),
                "--max-poa", str(args.max_poa),
                "--wave-size", str(args.wave_size),
                "--wait-hold", str(wait_hold_s),
                "--report-every", str(args.report_every),
            ],
            summary=f"Buy {len(normalized)} domains ({format_poa_human(format_micros_to_poa(total_micros))} POA)",
            kind="batch",
            op="batch_buy_many",
            wallet_alias="multi",
            target=f"{len(normalized)}_domains",
            amount_poa=format_poa_human(format_micros_to_poa(total_micros)),
            expires_at=int(tok["expires_at"]),
            background=True,
        ) is not None
        listed_cnt = sum(1 for x in normalized if x.get("list_sub_price"))
        waves = partition_into_waves(normalized, wave_size=args.wave_size)
        out = {
            "ok": True,
            "dry_run": True,
            "requires_inline_approval": needs_inline,
            "domain_count": len(normalized),
            "subname_listings": listed_cnt,
            "wave_count": len(waves),
            "wave_size": args.wave_size,
            "total_poa": format_micros_to_poa(total_micros),
            "max_cap_poa": format_micros_to_poa(cap_micros),
            "checkout_status": format_escrow_state_human(ec)[0],
            "unavailable_names": unavailable,
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            sample = ", ".join(x["name"] for x in normalized[:6]) + ("…" if len(normalized) > 6 else "")
            warn_u = f"\n⚠️ Unavailable/rejected ({len(unavailable)}): {', '.join(u['name'] + ' (' + u['reason'] + ')' for u in unavailable[:5])}" if unavailable else ""
            send_preset(
                "confirm-batch",
                text=(
                    f"🛒 Confirm Batch Buy ({len(normalized)} domains)\n"
                    f"• Names: {sample}\n"
                    f"• Spend: {format_poa_human(format_micros_to_poa(total_micros))} POA"
                    + (f" · {listed_cnt} subname listings" if listed_cnt else "")
                    + f"\n• {len(waves)} waves · expires in {tok['ttl_s']}s{warn_u}"
                ),
            )
        return 0

    ok, code, msg, is_resumed = _authorize_batch_run(args, binding)
    if not ok:
        if args.notify:
            notify_process_failed("Batch Buy", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    plan_sig = hashlib.sha256(
        json.dumps([[x["name"], x["wallet"], x["price_poa"], x.get("list_sub_price")] for x in normalized], separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]
    batch_id = f"batch_{plan_sig}"
    state_path = Path(args.state_file) if args.state_file else (batches_dir() / f"{batch_id}.json")
    state: Dict[str, Dict[str, Any]] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}

    pending = [x for x in normalized if not state.get(x["name"], {}).get("done")]
    already_done = len(normalized) - len(pending)
    durable_plan = persist_durable_input_file(batch_id, args.plan_file)
    register_resumable_job(
        job_id=batch_id,
        job_label="Batch Buy",
        cmd="buy-many",
        binding=binding,
        argv=[
            "buy-many",
            "--plan-file", durable_plan,
            "--max-poa", str(args.max_poa),
            "--state-file", str(state_path),
            "--wave-size", str(args.wave_size),
            "--wait-hold", str(wait_hold_s),
            "--report-every", str(args.report_every),
        ],
        state_file=str(state_path),
        total=len(normalized),
        done=already_done,
    )
    waves = partition_into_waves(pending, wave_size=args.wave_size)
    started_at = time.time()
    init_eta_s = max(15.0, len(waves) * 75.0)
    write_active_job(
        job="Batch Buy",
        batch_id=batch_id,
        status="running",
        done=already_done,
        total=len(normalized),
        step=f"wave 0/{len(waves)}",
        started_at=started_at,
        eta_s=init_eta_s,
    )

    if args.notify and not is_resumed:
        notify_process_started(
            f"Batch Buy ({already_done}/{len(normalized)})",
            process_id=batch_id,
            eta=format_eta(init_eta_s),
        )

    last_reported = already_done
    report_every = max(1, int(args.report_every))

    for w_idx, wave in enumerate(waves, start=1):
        done_pre = sum(1 for x in normalized if state.get(x["name"], {}).get("done"))
        fail_pre = sum(1 for x in normalized if state.get(x["name"], {}).get("failed"))
        if _check_cooperative_control(
            job="Batch Buy",
            batch_id=batch_id,
            done=done_pre,
            total=len(normalized),
            failed=fail_pre,
            started_at=started_at,
            notify=args.notify,
        ):
            return 0
        ec = _wait_escrow_live(
            notify=args.notify,
            max_wait_s=wait_hold_s,
            job_ctx={"job": "Batch Buy", "batch_id": batch_id, "done": done_pre, "total": len(normalized), "failed": fail_pre, "started_at": started_at},
        )
        wave_recs = []
        for it in wave:
            rec = state.setdefault(it["name"], {"name": it["name"], "wallet": it["wallet"], "price_poa": it["price_poa"]})
            rec.pop("failed", None)
            wave_recs.append((it, rec))

        eta_now = estimate_eta_seconds(
            started_at=started_at,
            completed_this_run=max(0, (done_pre - already_done) + fail_pre),
            remaining_items=max(0, len(normalized) - (done_pre + fail_pre)),
            fallback_sec_per_item=75.0 / max(1, args.wave_size),
        )
        write_active_job(
            job="Batch Buy",
            batch_id=batch_id,
            status="running",
            done=done_pre,
            total=len(normalized),
            step=f"wave {w_idx}/{len(waves)} · depositing",
            started_at=started_at,
            eta_s=eta_now,
            failed=fail_pre,
        )

        # Phase A: Intents & Deposits in parallel across distinct wallets (staggered to avoid DO burst)
        try:
            with ThreadPoolExecutor(max_workers=len(wave_recs)) as ex:
                futs = [
                    ex.submit(_phase_intent_and_deposit, it, rec, ec, wait_hold_s=wait_hold_s, stagger_s=0.5 * idx)
                    for idx, (it, rec) in enumerate(wave_recs)
                ]
                for f in futs:
                    f.result()
        finally:
            _atomic_save(state_path, state)

        # Phase B: Single shared K=5 finality wait for the whole wave
        write_active_job(
            job="Batch Buy",
            batch_id=batch_id,
            status="running",
            done=done_pre,
            total=len(normalized),
            step=f"wave {w_idx}/{len(waves)} · confirming",
            started_at=started_at,
            eta_s=eta_now,
            failed=fail_pre,
        )
        _wait_wave_finality([rec for _, rec in wave_recs])
        _atomic_save(state_path, state)

        # Phase C: Detect -> Mint -> List-sub in parallel across the wave
        ec = _wait_escrow_live(
            notify=args.notify,
            max_wait_s=wait_hold_s,
            job_ctx={"job": "Batch Buy", "batch_id": batch_id, "done": done_pre, "total": len(normalized), "failed": fail_pre, "started_at": started_at},
        )
        try:
            with ThreadPoolExecutor(max_workers=len(wave_recs)) as ex:
                futs = [
                    ex.submit(_phase_detect_buy_list, it, rec, caps, ec, wait_hold_s=wait_hold_s, stagger_s=0.5 * idx)
                    for idx, (it, rec) in enumerate(wave_recs)
                ]
                for f in futs:
                    f.result()
        finally:
            _atomic_save(state_path, state)

        done_now = sum(1 for x in normalized if state.get(x["name"], {}).get("done"))
        failed_now = sum(1 for x in normalized if state.get(x["name"], {}).get("failed"))
        eta_after = estimate_eta_seconds(
            started_at=started_at,
            completed_this_run=max(0, (done_now - already_done) + failed_now),
            remaining_items=max(0, len(normalized) - (done_now + failed_now)),
            fallback_sec_per_item=75.0 / max(1, args.wave_size),
        )
        write_active_job(
            job="Batch Buy",
            batch_id=batch_id,
            status="running",
            done=done_now,
            total=len(normalized),
            step=f"wave {w_idx}/{len(waves)}",
            started_at=started_at,
            eta_s=eta_after,
            failed=failed_now,
        )
        update_resumable_progress(batch_id, done=done_now, total=len(normalized), failed=failed_now)
        if args.notify and done_now - last_reported >= report_every and done_now < len(normalized):
            last_reported = done_now
            notify_process_progress(
                "Batch Buy",
                done=done_now,
                total=len(normalized),
                eta=format_eta(eta_after),
                detail=f"{failed_now} need retry" if failed_now else "",
            )

    done_items = [x for x in normalized if state.get(x["name"], {}).get("done")]
    failed_items = [(x["name"], state.get(x["name"], {}).get("failed")) for x in normalized if not state.get(x["name"], {}).get("done")]
    listed_done = sum(1 for x in normalized if state.get(x["name"], {}).get("listed"))
    spent_micros = sum(x["price_micros"] for x in done_items)
    elapsed_str = format_duration_short(time.time() - started_at)
    final_status = "done" if not failed_items else "partial"
    write_active_job(
        job="Batch Buy",
        batch_id=batch_id,
        status=final_status,
        done=len(done_items),
        total=len(normalized),
        step="complete",
        started_at=started_at,
        eta_s=0,
        failed=len(failed_items),
    )
    complete_resumable_job(batch_id, status=final_status, done=len(done_items), total=len(normalized), failed=len(failed_items))

    summary = {
        "ok": len(failed_items) == 0,
        "batch_id": batch_id,
        "state_file": str(state_path),
        "done": len(done_items),
        "total": len(normalized),
        "listed": listed_done,
        "spent_poa": format_micros_to_poa(spent_micros),
        "elapsed": elapsed_str,
        "failed": [{"name": n, "reason": r} for n, r in failed_items],
    }
    print(json.dumps(summary, indent=2))
    if args.notify:
        summary_line = f"{len(done_items)}/{len(normalized)} · {format_poa_human(format_micros_to_poa(spent_micros))} POA · {elapsed_str}"
        if listed_done:
            summary_line += f" · {listed_done} listed"
        if failed_items:
            summary_line += f" · {len(failed_items)} failed"
        notify_process_completed(
            "Batch Buy" if not failed_items else "Batch Buy (Partial)",
            process_id=batch_id,
            summary=summary_line,
            preset="kitchen-sink",
        )
    return 0 if not failed_items else 4


def cmd_split(args: argparse.Namespace) -> int:
    """Fast sequential-nonce multi-wallet funding from one source wallet (zero stale-nonce 400s)."""
    alias, wallet = load_wallet(args.from_wallet)
    raw_targets = json.loads(Path(args.targets_file).read_text(encoding="utf-8"))
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("Targets file must be a non-empty JSON list of {to, amount, [memo]}")
    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=False)

    transfers: List[Dict[str, Any]] = []
    total_micros = 0
    for row in raw_targets:
        to_addr, to_label = resolve_address_or_alias(row["to"])
        m = parse_poa_to_micros(str(row["amount"]), allow_zero=False)
        total_micros += m
        transfers.append(
            {
                "to": to_addr,
                "to_label": to_label,
                "amount_poa": format_micros_to_poa(m),
                "amount_micros": m,
                "memo": str(row.get("memo") or ""),
            }
        )
    if total_micros > cap_micros:
        raise ValueError(
            f"SPLIT_CAP_EXCEEDED: Total {format_poa_human(format_micros_to_poa(total_micros))} POA > cap {format_poa_human(format_micros_to_poa(cap_micros))} POA"
        )

    binding = canonical_binding(
        op="batch_split",
        wallet_alias=alias,
        actor=wallet["address"],
        target=f"{len(transfers)}_wallets",
        amount_micros=total_micros,
        params={"transfers": [[t["to"], t["amount_poa"], t["memo"]] for t in transfers]},
    )

    if args.dry_run or (not args.confirm and not getattr(args, "resume_job", None)):
        ctx = fetch_transfer_context(wallet["address"])
        eff_micros = int(ctx.get("effective_spendable_micros", 0))
        sufficient = eff_micros >= total_micros
        needs_inline = total_micros > INLINE_APPROVAL_THRESHOLD_MICROS
        tok = mint_token(
            binding,
            ttl_s=900 if needs_inline else 300,
            summary=f"Split {format_poa_human(format_micros_to_poa(total_micros))} POA from {alias} to {len(transfers)} wallets",
        )
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script="poa_batch.py",
            argv=[
                "split",
                "--from", alias,
                "--targets-file", str(Path(args.targets_file).resolve()),
                "--max-poa", str(args.max_poa),
            ],
            summary=f"Split {format_poa_human(format_micros_to_poa(total_micros))} POA from {alias} to {len(transfers)} wallets",
            kind="batch",
            op="batch_split",
            wallet_alias=alias,
            target=f"{len(transfers)}_wallets",
            amount_poa=format_poa_human(format_micros_to_poa(total_micros)),
            expires_at=int(tok["expires_at"]),
            background=True,
        ) is not None
        out = {
            "ok": True,
            "dry_run": True,
            "sufficient_balance": sufficient,
            "requires_inline_approval": needs_inline,
            "from_alias": alias,
            "count": len(transfers),
            "total_poa": format_micros_to_poa(total_micros),
            "effective_spendable_poa": ctx.get("effective_spendable_poa"),
            "start_nonce": ctx["next_nonce"],
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            warn = "" if sufficient else "\n⚠️ Insufficient spendable balance."
            send_preset(
                "confirm-large-spend" if needs_inline else "confirm-spend",
                text=(
                    f"📤 Confirm Batch Transfer ({len(transfers)} wallets)\n"
                    f"• From: {alias} · Total: {format_poa_human(format_micros_to_poa(total_micros))} POA\n"
                    f"• Available: {format_poa_human(ctx.get('effective_spendable_poa'))} POA{warn}"
                ),
            )
        return 0

    ok, code, msg, is_resumed = _authorize_batch_run(args, binding)
    if not ok:
        if args.notify:
            notify_process_failed("Split Transfer", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    split_sig = hashlib.sha256(
        json.dumps([[t["to"], t["amount_poa"], t["memo"]] for t in transfers], separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]
    split_id = f"split_{split_sig}"
    state_path = Path(args.state_file) if getattr(args, "state_file", None) else (batches_dir() / f"{split_id}.json")
    split_state: Dict[str, Any] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    durable_targets = persist_durable_input_file(split_id, args.targets_file)
    already_sent = sum(1 for i in range(1, len(transfers) + 1) if split_state.get(str(i), {}).get("sent_or_unknown"))
    register_resumable_job(
        job_id=split_id,
        job_label=f"Split ({alias})",
        cmd="split",
        binding=binding,
        argv=[
            "split",
            "--from", alias,
            "--targets-file", durable_targets,
            "--max-poa", str(args.max_poa),
            "--state-file", str(state_path),
        ],
        state_file=str(state_path),
        total=len(transfers),
        done=already_sent,
    )

    started_at = time.time()
    init_eta_s = max(2.0, max(1, len(transfers) - already_sent) * 0.4)
    write_active_job(job="Split", batch_id=split_id, status="running", done=already_sent, total=len(transfers), step="sending", started_at=started_at, eta_s=init_eta_s)
    if args.notify and not is_resumed:
        notify_process_started(
            f"Split ({len(transfers)} wallets)",
            wallet=alias,
            eta=format_eta(init_eta_s),
        )

    ctx = fetch_transfer_context(wallet["address"])
    nonce = ctx["next_nonce"]
    parents = ctx["parents"]
    cutoff = ctx["cutoff"]

    sent = sum(1 for i in range(1, len(transfers) + 1) if split_state.get(str(i), {}).get("status") == "sent")
    unknown = sum(1 for i in range(1, len(transfers) + 1) if split_state.get(str(i), {}).get("status") == "unknown")
    rejected = 0
    results = [split_state[str(i)] for i in range(1, len(transfers) + 1) if str(i) in split_state]
    for idx_t, t in enumerate(transfers, start=1):
        if split_state.get(str(idx_t), {}).get("sent_or_unknown"):
            continue
        if _check_cooperative_control(
            job="Split",
            batch_id=split_id,
            done=sent + unknown,
            total=len(transfers),
            failed=rejected,
            started_at=started_at,
            notify=args.notify,
        ):
            return 0
        res, txid, used_nonce = _broadcast_with_nonce_heal(
            wallet,
            alias,
            to_address=t["to"],
            amount_poa=t["amount_poa"],
            memo=t["memo"],
            nonce=nonce,
            cutoff=cutoff,
            parents=parents,
            quiet_watch=True,
        )
        entry = {"index": idx_t, "to": t["to_label"], "amount_poa": t["amount_poa"], "nonce": used_nonce, "txid": txid, "state": res.get("state")}
        if res.get("ok"):
            entry["status"] = "sent"
            entry["sent_or_unknown"] = True
            sent += 1
            nonce = used_nonce + 1
        elif res.get("status") == "UNKNOWN":
            entry["status"] = "unknown"
            entry["sent_or_unknown"] = True
            unknown += 1
            nonce = used_nonce + 1
        else:
            entry["status"] = "rejected"
            entry["sent_or_unknown"] = False
            rejected += 1
            split_state[str(idx_t)] = entry
            results.append(entry)
            _atomic_save(state_path, split_state)
            break
        split_state[str(idx_t)] = entry
        results.append(entry)
        _atomic_save(state_path, split_state)
        eta_now = estimate_eta_seconds(started_at=started_at, completed_this_run=max(1, (sent + unknown) - already_sent), remaining_items=len(transfers) - (sent + unknown), fallback_sec_per_item=0.4)
        write_active_job(job="Split", batch_id=split_id, status="running", done=sent + unknown, total=len(transfers), step="sending", started_at=started_at, eta_s=eta_now, failed=rejected)
        update_resumable_progress(split_id, done=sent + unknown, total=len(transfers), failed=rejected)

    elapsed_str = format_duration_short(time.time() - started_at)
    final_status = "done" if rejected == 0 else "failed"
    write_active_job(job="Split", batch_id=split_id, status=final_status, done=sent + unknown, total=len(transfers), step="complete", started_at=started_at, eta_s=0, failed=rejected)
    complete_resumable_job(split_id, status=final_status, done=sent + unknown, total=len(transfers), failed=rejected)
    out = {
        "ok": rejected == 0,
        "from_alias": alias,
        "sent": sent,
        "unknown_watching": unknown,
        "rejected": rejected,
        "total": len(transfers),
        "elapsed": elapsed_str,
        "results": results,
    }
    print(json.dumps(out, indent=2))
    if args.notify:
        summary = f"{sent}/{len(transfers)} sent" + (f" · {unknown} in-flight" if unknown else "")
        if rejected:
            notify_process_failed(
                f"Split ({alias})",
                reason=f"Stopped at {sent}/{len(transfers)} ({rejected} rejected).",
                safety_status="🔒 Sent locked DO NOT RESEND; unsent 0 POA.",
            )
        else:
            notify_process_completed(
                f"Split ({alias})",
                summary=f"{summary} · {format_poa_human(format_micros_to_poa(total_micros))} POA · {elapsed_str}",
                preset="post",
            )
    return 0 if rejected == 0 else 4


def cmd_fund_escrow(args: argparse.Namespace) -> int:
    """
    Fund multiple wallets' escrow balances in parallel waves (intent -> deposit -> shared finality -> detect).
    Supports fixed `--amount <POA>` OR top-up `--target-escrow <POA>` (deposits exact shortfall per wallet),
    resumable state files, idempotent hold/503/timeout retries, and bad-nonce self-healing.
    """
    aliases = [w.strip() for w in args.wallets.split(",") if w.strip()]
    if not aliases:
        raise ValueError("Provide --wallets 'TG1-01,TG1-02,...'")
    if not args.amount and not getattr(args, "target_escrow", None):
        raise ValueError("Provide either --amount <POA> or --target-escrow <POA>.")

    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=False)
    wait_hold_s = max(60, int(getattr(args, "wait_hold", 1800) or 1800))
    ec = fetch_escrow_capabilities()

    loaded_wallets: List[Tuple[str, Dict[str, Any]]] = [load_wallet(a) for a in aliases]
    items: List[Dict[str, Any]] = []
    skipped_already_funded: List[str] = []

    resumed_items_path = (
        (resume_plans_dir() / f"{args.resume_job}.json")
        if getattr(args, "resume_job", None)
        else None
    )
    if resumed_items_path and resumed_items_path.is_file():
        saved_items = json.loads(resumed_items_path.read_text(encoding="utf-8"))
        for row in saved_items:
            al, w = load_wallet(row["wallet"])
            m = parse_poa_to_micros(str(row["price_poa"]), allow_zero=False)
            items.append({
                "name": al,
                "wallet": al,
                "wallet_address": w["address"],
                "price_poa": format_micros_to_poa(m),
                "price_micros": m,
            })
    elif getattr(args, "target_escrow", None):
        target_micros = parse_poa_to_micros(args.target_escrow, allow_zero=False)
        with ThreadPoolExecutor(max_workers=min(6, len(loaded_wallets))) as ex:
            avails = list(ex.map(lambda tup: fetch_escrow_available_micros(tup[1], ec), loaded_wallets))
        for (al, w), avail in zip(loaded_wallets, avails):
            shortfall = max(0, target_micros - int(avail))
            if shortfall == 0:
                skipped_already_funded.append(al)
                continue
            items.append({
                "name": al,
                "wallet": al,
                "wallet_address": w["address"],
                "price_poa": format_micros_to_poa(shortfall),
                "price_micros": shortfall,
                "current_escrow_poa": format_micros_to_poa(int(avail)),
            })
        if not items:
            out = {
                "ok": True,
                "dry_run": bool(args.dry_run or not args.confirm),
                "wallet_count": 0,
                "already_at_target": skipped_already_funded,
                "target_escrow_poa": format_micros_to_poa(target_micros),
                "total_poa": "0.000000",
                "note": "All wallets already meet or exceed target escrow balance — 0 POA deposit needed.",
            }
            print(json.dumps(out, indent=2))
            return 0
    else:
        per_micros = parse_poa_to_micros(args.amount, allow_zero=False)
        per_poa = format_micros_to_poa(per_micros)
        for al, w in loaded_wallets:
            items.append({
                "name": al,
                "wallet": al,
                "wallet_address": w["address"],
                "price_poa": per_poa,
                "price_micros": per_micros,
            })

    total_micros = sum(int(x["price_micros"]) for x in items)
    if total_micros > cap_micros:
        raise ValueError(
            f"FUND_CAP_EXCEEDED: {len(items)} wallets require "
            f"{format_poa_human(format_micros_to_poa(total_micros))} POA > cap {format_poa_human(format_micros_to_poa(cap_micros))} POA"
        )

    binding = canonical_binding(
        op="batch_fund_escrow",
        wallet_alias="multi",
        actor=items[0]["wallet_address"],
        target=f"{len(items)}_escrow_deposits",
        amount_micros=total_micros,
        params={"items": [[x["wallet"], x["price_poa"]] for x in items]},
    )
    if args.dry_run or (not args.confirm and not getattr(args, "resume_job", None)):
        # Best-effort preflight native spendable check so low-balance wallets are caught BEFORE sending
        def _check_native(it: Dict[str, Any]) -> Optional[Dict[str, str]]:
            try:
                st = fetch_address_state(it["wallet_address"], compact=True)
                sp = int(st.get("effective_spendable_micros", 0))
                if sp < int(it["price_micros"]):
                    return {
                        "wallet": it["wallet"],
                        "need_poa": it["price_poa"],
                        "spendable_poa": format_micros_to_poa(sp),
                    }
            except Exception:
                pass
            return None

        insufficient_wallets: List[Dict[str, str]] = []
        with ThreadPoolExecutor(max_workers=min(6, len(items))) as ex:
            for warn in ex.map(_check_native, items):
                if warn:
                    insufficient_wallets.append(warn)

        needs_inline = total_micros > INLINE_APPROVAL_THRESHOLD_MICROS
        tok = mint_token(
            binding,
            ttl_s=900 if needs_inline else 300,
            summary=f"Fund {len(items)} wallets ({format_poa_human(format_micros_to_poa(total_micros))} POA total) into escrow",
        )
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script="poa_batch.py",
            argv=[
                "fund-escrow",
                "--wallets", args.wallets,
                "--max-poa", str(args.max_poa),
                "--wave-size", str(args.wave_size),
                "--wait-hold", str(wait_hold_s),
            ] + (["--target-escrow", str(args.target_escrow)] if getattr(args, "target_escrow", None) else ["--amount", str(args.amount)]),
            summary=f"Fund {len(items)} wallets ({format_poa_human(format_micros_to_poa(total_micros))} POA total) into escrow",
            kind="batch",
            op="batch_fund_escrow",
            wallet_alias="multi",
            target=f"{len(items)}_escrow_deposits",
            amount_poa=format_poa_human(format_micros_to_poa(total_micros)),
            expires_at=int(tok["expires_at"]),
            background=True,
        ) is not None
        waves = partition_into_waves(items, wave_size=args.wave_size)
        unique_amts = sorted({x["price_poa"] for x in items})
        out: Dict[str, Any] = {
            "ok": True,
            "dry_run": True,
            "requires_inline_approval": needs_inline,
            "wallet_count": len(items),
            "per_wallet_poa": unique_amts[0] if len(unique_amts) == 1 else "variable",
            "total_poa": format_micros_to_poa(total_micros),
            "wave_count": len(waves),
            "wave_size": args.wave_size,
            "checkout_status": format_escrow_state_human(ec)[0],
            "insufficient_wallets": insufficient_wallets,
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        if skipped_already_funded:
            out["already_at_target"] = skipped_already_funded
        if len(unique_amts) > 1:
            out["per_wallet_plan"] = [{"wallet": x["wallet"], "deposit_poa": x["price_poa"]} for x in items]
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            amt_desc = (
                f"{format_poa_human(unique_amts[0])} POA each"
                if len(unique_amts) == 1
                else f"variable top-up (up to {format_poa_human(unique_amts[-1])} POA)"
            )
            warn_bal = (
                f"\n⚠️ Low native balance ({len(insufficient_wallets)}): "
                + ", ".join(f"{w['wallet']} ({format_poa_human(w['spendable_poa'])}/{format_poa_human(w['need_poa'])})" for w in insufficient_wallets[:4])
                if insufficient_wallets
                else ""
            )
            send_preset(
                "confirm-batch",
                text=(
                    f"🪙 Confirm Escrow Funding ({len(items)} wallets)\n"
                    f"• {amt_desc} · Total: {format_poa_human(format_micros_to_poa(total_micros))} POA\n"
                    f"• Runs in {len(waves)} waves (size {args.wave_size}) · expires in {tok['ttl_s']}s{warn_bal}"
                ),
            )
        return 0

    ok, code, msg, is_resumed = _authorize_batch_run(args, binding)
    if not ok:
        if args.notify:
            notify_process_failed("Batch Escrow Funding", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    fund_sig = hashlib.sha256(
        json.dumps([[x["wallet"], x["price_poa"]] for x in items], separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]
    fund_id = f"fund_{fund_sig}"
    state_path = Path(args.state_file) if getattr(args, "state_file", None) else (batches_dir() / f"{fund_id}.json")
    recs: Dict[str, Dict[str, Any]] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}

    # Reset stale records whose amount changed (e.g. new funding amount for same wallet set)
    for it in items:
        prev = recs.get(it["wallet"])
        if prev and prev.get("credited") and prev.get("amount_poa") == it["price_poa"]:
            continue
        if prev and prev.get("amount_poa") != it["price_poa"]:
            recs.pop(it["wallet"], None)

    pending_items = [it for it in items if not recs.get(it["wallet"], {}).get("credited")]
    already_credited = len(items) - len(pending_items)
    _atomic_save(resume_plans_dir() / f"{fund_id}.json", [{"wallet": x["wallet"], "price_poa": x["price_poa"]} for x in items])
    fund_argv = [
        "fund-escrow",
        "--wallets", args.wallets,
        "--max-poa", str(args.max_poa),
        "--state-file", str(state_path),
        "--wave-size", str(args.wave_size),
        "--wait-hold", str(wait_hold_s),
    ]
    if args.amount:
        fund_argv.extend(["--amount", str(args.amount)])
    elif getattr(args, "target_escrow", None):
        fund_argv.extend(["--target-escrow", str(args.target_escrow)])
    register_resumable_job(
        job_id=fund_id,
        job_label="Fund Escrow",
        cmd="fund-escrow",
        binding=binding,
        argv=fund_argv,
        state_file=str(state_path),
        total=len(items),
        done=already_credited,
    )
    waves = partition_into_waves(pending_items, wave_size=args.wave_size)
    started_at = time.time()
    init_eta_s = max(15.0, len(waves) * 70.0)
    write_active_job(
        job="Fund Escrow",
        batch_id=fund_id,
        status="running",
        done=already_credited,
        total=len(items),
        step=f"wave 0/{len(waves)}",
        started_at=started_at,
        eta_s=init_eta_s,
    )
    if args.notify and not is_resumed:
        notify_process_started(
            f"Fund Escrow ({already_credited}/{len(items)})",
            process_id=fund_id,
            eta=format_eta(init_eta_s),
        )

    for w_idx, wave in enumerate(waves, start=1):
        done_pre = sum(1 for it in items if recs.get(it["wallet"], {}).get("credited"))
        fail_pre = sum(1 for it in items if recs.get(it["wallet"], {}).get("failed"))
        if _check_cooperative_control(
            job="Fund Escrow",
            batch_id=fund_id,
            done=done_pre,
            total=len(items),
            failed=fail_pre,
            started_at=started_at,
            notify=args.notify,
        ):
            return 0
        ec = _wait_escrow_live(
            notify=args.notify,
            max_wait_s=wait_hold_s,
            job_ctx={"job": "Fund Escrow", "batch_id": fund_id, "done": done_pre, "total": len(items), "failed": fail_pre, "started_at": started_at},
        )
        wrecs = []
        for it in wave:
            rec = recs.setdefault(it["wallet"], {"wallet": it["wallet"], "amount_poa": it["price_poa"]})
            rec.pop("failed", None)
            wrecs.append((it, rec))

        # Phase A: Intents & Deposits (staggered + idempotent hold/503/timeout retry + nonce self-heal!)
        try:
            with ThreadPoolExecutor(max_workers=len(wrecs)) as ex:
                futs = [
                    ex.submit(
                        _phase_intent_and_deposit,
                        it,
                        rec,
                        ec,
                        is_domain=False,
                        wait_hold_s=wait_hold_s,
                        stagger_s=0.5 * idx,
                    )
                    for idx, (it, rec) in enumerate(wrecs)
                ]
                for f in futs:
                    f.result()
        finally:
            _atomic_save(state_path, recs)

        # Phase B: Shared wave K=5 finality wait
        _wait_wave_finality([rec for _, rec in wrecs])
        _atomic_save(state_path, recs)

        # Phase C: Detect with idempotent retry on hold/503/timeout
        ec = _wait_escrow_live(
            notify=args.notify,
            max_wait_s=wait_hold_s,
            job_ctx={"job": "Fund Escrow", "batch_id": fund_id, "done": done_pre, "total": len(items), "failed": fail_pre, "started_at": started_at},
        )

        def _detect_one(idx: int, it: Dict[str, Any], rec: Dict[str, Any]) -> None:
            if rec.get("failed") or rec.get("credited"):
                return
            if not rec.get("deposit_final"):
                rec["failed"] = "deposit not final within wave window (safe to resume)"
                return
            if idx > 0:
                time.sleep(0.5 * idx)
            _, w = load_wallet(it["wallet"])
            rc, resp, _, _ = _submit_escrow_with_retry(
                w,
                ec,
                "detect",
                {"intent": rec["intent"], "txid": rec["deposit_txid"]},
                timeout=ESCROW_POST_TIMEOUT_S,
                wait_hold_s=wait_hold_s,
            )
            if 200 <= rc < 300:
                rec["credited"] = True
                rec.pop("failed", None)
            else:
                rec["failed"] = f"detect HTTP {rc}: {redact_secrets(str(resp)[:140])}"

        try:
            with ThreadPoolExecutor(max_workers=len(wrecs)) as ex:
                futs = [ex.submit(_detect_one, idx, it, rec) for idx, (it, rec) in enumerate(wrecs)]
                for f in futs:
                    f.result()
        finally:
            _atomic_save(state_path, recs)

        done_now = sum(1 for it in items if recs.get(it["wallet"], {}).get("credited"))
        failed_now = sum(1 for it in items if recs.get(it["wallet"], {}).get("failed"))
        eta_now = estimate_eta_seconds(
            started_at=started_at,
            completed_this_run=max(0, (done_now - already_credited) + failed_now),
            remaining_items=max(0, len(items) - (done_now + failed_now)),
            fallback_sec_per_item=70.0 / max(1, args.wave_size),
        )
        write_active_job(
            job="Fund Escrow",
            batch_id=fund_id,
            status="running",
            done=done_now,
            total=len(items),
            step=f"wave {w_idx}/{len(waves)}",
            started_at=started_at,
            eta_s=eta_now,
            failed=failed_now,
        )
        update_resumable_progress(fund_id, done=done_now, total=len(items), failed=failed_now)
        if args.notify and w_idx < len(waves):
            notify_process_progress(
                "Fund Escrow",
                done=done_now,
                total=len(items),
                eta=format_eta(eta_now),
                detail=f"{failed_now} failed" if failed_now else "",
            )

    credited = [it["wallet"] for it in items if recs.get(it["wallet"], {}).get("credited")]
    failed = [{"wallet": it["wallet"], "reason": recs.get(it["wallet"], {}).get("failed")} for it in items if not recs.get(it["wallet"], {}).get("credited")]
    elapsed_str = format_duration_short(time.time() - started_at)
    final_status = "done" if not failed else "partial"
    write_active_job(
        job="Fund Escrow",
        batch_id=fund_id,
        status=final_status,
        done=len(credited),
        total=len(items),
        step="complete",
        started_at=started_at,
        eta_s=0,
        failed=len(failed),
    )
    complete_resumable_job(fund_id, status=final_status, done=len(credited), total=len(items), failed=len(failed))
    out = {
        "ok": len(failed) == 0,
        "batch_id": fund_id,
        "state_file": str(state_path),
        "credited": len(credited),
        "total": len(items),
        "elapsed": elapsed_str,
        "failed": failed,
        "details": {it["wallet"]: recs.get(it["wallet"]) for it in items},
    }
    print(json.dumps(out, indent=2))
    if args.notify:
        summary_line = f"{len(credited)}/{len(items)} credited · {format_poa_human(format_micros_to_poa(total_micros))} POA · {elapsed_str}"
        if failed:
            summary_line += f" · {len(failed)} failed"
        notify_process_completed(
            "Fund Escrow" if not failed else "Fund Escrow (Partial)",
            process_id=fund_id,
            summary=summary_line,
            preset="post",
        )
    return 0 if not failed else 4


def cmd_bid_many(args: argparse.Namespace) -> int:
    """Place validated escrow auction bids in-process using exact `{"auction","amount"}` schema."""
    raw_bids = json.loads(Path(args.bids_file).read_text(encoding="utf-8"))
    if not isinstance(raw_bids, list) or not raw_bids:
        raise ValueError("Bids file must be a non-empty JSON list of {wallet, auction, amount}")
    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=False)
    wait_hold_s = max(60, int(getattr(args, "wait_hold", 1800) or 1800))

    bids: List[Dict[str, Any]] = []
    total_micros = 0
    for row in raw_bids:
        al, w = load_wallet(row["wallet"])
        auc_id = str(row.get("auction") or row.get("id") or "").strip()
        if not auc_id:
            raise ValueError(f"Missing auction id in bid row: {row}")
        m = parse_poa_to_micros(str(row["amount"]), allow_zero=False)
        total_micros += m
        bids.append({"wallet": al, "address": w["address"], "auction": auc_id, "name": row.get("name") or short_id(auc_id), "amount_poa": format_micros_to_poa(m), "amount_micros": m})
    if total_micros > cap_micros:
        raise ValueError(
            f"BID_CAP_EXCEEDED: Total {format_poa_human(format_micros_to_poa(total_micros))} POA > cap {format_poa_human(format_micros_to_poa(cap_micros))} POA"
        )

    binding = canonical_binding(
        op="batch_bid_many",
        wallet_alias="multi",
        actor=bids[0]["address"],
        target=f"{len(bids)}_bids",
        amount_micros=total_micros,
        params={"bids": [[b["wallet"], b["auction"], b["amount_poa"]] for b in bids]},
    )
    if args.dry_run or (not args.confirm and not getattr(args, "resume_job", None)):
        ec = fetch_escrow_capabilities()
        needs_inline = total_micros > INLINE_APPROVAL_THRESHOLD_MICROS
        tok = mint_token(
            binding,
            ttl_s=900 if needs_inline else 300,
            summary=f"Place {len(bids)} auction bids ({format_poa_human(format_micros_to_poa(total_micros))} POA total)",
        )
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script="poa_batch.py",
            argv=[
                "bid-many",
                "--bids-file", str(Path(args.bids_file).resolve()),
                "--max-poa", str(args.max_poa),
                "--wait-hold", str(wait_hold_s),
            ],
            summary=f"Place {len(bids)} auction bids ({format_poa_human(format_micros_to_poa(total_micros))} POA total)",
            kind="batch",
            op="batch_bid_many",
            wallet_alias="multi",
            target=f"{len(bids)}_bids",
            amount_poa=format_poa_human(format_micros_to_poa(total_micros)),
            expires_at=int(tok["expires_at"]),
            background=True,
        ) is not None
        out = {
            "ok": True,
            "dry_run": True,
            "requires_inline_approval": needs_inline,
            "bid_count": len(bids),
            "total_poa": format_micros_to_poa(total_micros),
            "checkout_status": format_escrow_state_human(ec)[0],
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            send_preset(
                "confirm-spend",
                text=(
                    f"📈 Confirm {len(bids)} Auction Bids\n"
                    f"• Total bid volume: {format_poa_human(format_micros_to_poa(total_micros))} POA (cap {format_poa_human(format_micros_to_poa(cap_micros))} POA)\n"
                    f"• Expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg, is_resumed = _authorize_batch_run(args, binding)
    if not ok:
        if args.notify:
            notify_process_failed("Batch Auction Bids", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    bid_sig = hashlib.sha256(
        json.dumps([[b["wallet"], b["auction"], b["amount_poa"]] for b in bids], separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]
    bid_id = f"bid_{bid_sig}"
    state_path = Path(args.state_file) if getattr(args, "state_file", None) else (batches_dir() / f"{bid_id}.json")
    bid_state: Dict[str, Any] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    durable_bids = persist_durable_input_file(bid_id, args.bids_file)
    already_placed = sum(1 for i in range(1, len(bids) + 1) if bid_state.get(str(i), {}).get("ok"))
    register_resumable_job(
        job_id=bid_id,
        job_label="Auction Bids",
        cmd="bid-many",
        binding=binding,
        argv=[
            "bid-many",
            "--bids-file", durable_bids,
            "--max-poa", str(args.max_poa),
            "--state-file", str(state_path),
            "--wait-hold", str(wait_hold_s),
        ],
        state_file=str(state_path),
        total=len(bids),
        done=already_placed,
    )

    started_at = time.time()
    init_eta_s = max(5.0, max(1, len(bids) - already_placed) * 15.0)
    ec = _wait_escrow_live(
        notify=args.notify,
        max_wait_s=wait_hold_s,
        job_ctx={"job": "Auction Bids", "done": already_placed, "total": len(bids), "started_at": started_at},
    )
    write_active_job(job="Auction Bids", batch_id=bid_id, status="running", done=already_placed, total=len(bids), step="bidding", started_at=started_at, eta_s=init_eta_s)
    if args.notify and not is_resumed:
        notify_process_started(f"Auction Bids ({already_placed}/{len(bids)})", eta=format_eta(init_eta_s))

    placed = already_placed
    failed = []
    results = [bid_state[str(i)] for i in range(1, len(bids) + 1) if str(i) in bid_state and bid_state[str(i)].get("ok")]
    for idx_b, b in enumerate(bids, start=1):
        if bid_state.get(str(idx_b), {}).get("ok"):
            continue
        if _check_cooperative_control(
            job="Auction Bids",
            batch_id=bid_id,
            done=placed,
            total=len(bids),
            failed=len(failed),
            started_at=started_at,
            notify=args.notify,
        ):
            return 0
        _, w = load_wallet(b["wallet"])
        rc, resp, eid, ec = _submit_escrow_with_retry(
            w,
            ec,
            "bid",
            {"auction": b["auction"], "amount": b["amount_poa"]},
            timeout=ESCROW_POST_TIMEOUT_S,
            wait_hold_s=wait_hold_s,
            notify=args.notify,
            job_ctx={"job": "Auction Bids", "done": placed, "total": len(bids), "failed": len(failed), "started_at": started_at},
        )
        ok_bid = 200 <= rc < 300
        err_code = resp.get("code") if isinstance(resp, dict) else rc
        entry = {"name": b["name"], "wallet": b["wallet"], "amount_poa": b["amount_poa"], "ok": ok_bid, "code": err_code, "entry_id": eid}
        bid_state[str(idx_b)] = entry
        _atomic_save(state_path, bid_state)
        results.append(entry)
        if ok_bid:
            placed += 1
        else:
            failed.append({"name": b["name"], "wallet": b["wallet"], "code": err_code})
        eta_now = estimate_eta_seconds(started_at=started_at, completed_this_run=max(1, (placed + len(failed)) - already_placed), remaining_items=len(bids) - (placed + len(failed)), fallback_sec_per_item=15.0)
        write_active_job(job="Auction Bids", batch_id=bid_id, status="running", done=placed, total=len(bids), step="bidding", started_at=started_at, eta_s=eta_now, failed=len(failed))
        update_resumable_progress(bid_id, done=placed, total=len(bids), failed=len(failed))
        if args.notify and idx_b < len(bids) and (idx_b % 5 == 0):
            notify_process_progress("Auction Bids", done=idx_b, total=len(bids), eta=format_eta(eta_now))

    elapsed_str = format_duration_short(time.time() - started_at)
    final_status = "done" if not failed else "partial"
    write_active_job(job="Auction Bids", batch_id=bid_id, status=final_status, done=placed, total=len(bids), step="complete", started_at=started_at, eta_s=0, failed=len(failed))
    complete_resumable_job(bid_id, status=final_status, done=placed, total=len(bids), failed=len(failed))
    out = {"ok": len(failed) == 0, "placed": placed, "total": len(bids), "elapsed": elapsed_str, "failed": failed, "results": results}
    print(json.dumps(out, indent=2))
    if args.notify:
        summary = f"{placed}/{len(bids)} placed · {elapsed_str}"
        if failed:
            summary += f" · {len(failed)} skipped"
        notify_process_completed("Auction Bids", summary=summary, preset="auctions")
    return 0 if not failed else 4


def cmd_buy_fixed_many(args: argparse.Namespace) -> int:
    """
    Buy multiple open fixed-price POA listings in-process (`{"auction","amount"}` schema).
    Replaces ad-hoc `buyback.sh.py` scratch loops with button-gated, resumable,
    hold-aware, cap-enforced execution that skips already-owned/closed listings cleanly.
    """
    src_path = getattr(args, "listings_file", None) or getattr(args, "items_file", None)
    if not src_path:
        raise ValueError("Missing --listings-file (JSON list of {wallet, auction/id, name?, amount/price})")
    raw_rows = json.loads(Path(src_path).read_text(encoding="utf-8"))
    if not isinstance(raw_rows, list) or not raw_rows:
        raise ValueError("Listings file must be a non-empty JSON list of {wallet, auction/id, amount/price}")
    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=False)
    wait_hold_s = max(60, int(getattr(args, "wait_hold", 1800) or 1800))

    items: List[Dict[str, Any]] = []
    total_micros = 0
    for row in raw_rows:
        al, w = load_wallet(row["wallet"])
        lid = str(row.get("auction") or row.get("listing_id") or row.get("id") or "").strip()
        if not lid:
            raise ValueError(f"Missing listing/auction id in row: {row}")
        raw_amt = row.get("amount") if row.get("amount") is not None else row.get("price")
        if raw_amt is None:
            raise ValueError(f"Missing amount/price in row: {row}")
        m = parse_poa_to_micros(str(raw_amt), allow_zero=False)
        total_micros += m
        items.append({
            "wallet": al,
            "address": w["address"],
            "auction": lid,
            "name": str(row.get("name") or short_id(lid)),
            "amount_poa": format_micros_to_poa(m),
            "amount_micros": m,
        })
    if total_micros > cap_micros:
        raise ValueError(
            f"BUY_FIXED_CAP_EXCEEDED: Total {format_poa_human(format_micros_to_poa(total_micros))} POA > cap {format_poa_human(format_micros_to_poa(cap_micros))} POA"
        )

    binding = canonical_binding(
        op="batch_buy_fixed_many",
        wallet_alias="multi",
        actor=items[0]["address"],
        target=f"{len(items)}_fixed_listings",
        amount_micros=total_micros,
        params={"items": [[x["wallet"], x["auction"], x["amount_poa"]] for x in items]},
    )
    if args.dry_run or (not args.confirm and not getattr(args, "resume_job", None)):
        ec = fetch_escrow_capabilities()
        needs_inline = total_micros > INLINE_APPROVAL_THRESHOLD_MICROS
        tok = mint_token(
            binding,
            ttl_s=900 if needs_inline else 300,
            summary=f"Buy {len(items)} fixed listings ({format_poa_human(format_micros_to_poa(total_micros))} POA total)",
        )
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script="poa_batch.py",
            argv=[
                "buy-fixed-many",
                "--listings-file", str(Path(src_path).resolve()),
                "--max-poa", str(args.max_poa),
                "--wait-hold", str(wait_hold_s),
            ],
            summary=f"Buy {len(items)} fixed listings ({format_poa_human(format_micros_to_poa(total_micros))} POA total)",
            kind="batch",
            op="batch_buy_fixed_many",
            wallet_alias="multi",
            target=f"{len(items)}_fixed_listings",
            amount_poa=format_poa_human(format_micros_to_poa(total_micros)),
            expires_at=int(tok["expires_at"]),
            background=True,
        ) is not None
        out = {
            "ok": True,
            "dry_run": True,
            "requires_inline_approval": needs_inline,
            "listing_count": len(items),
            "total_poa": format_micros_to_poa(total_micros),
            "max_cap_poa": format_micros_to_poa(cap_micros),
            "checkout_status": format_escrow_state_human(ec)[0],
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            sample = ", ".join(x["name"] for x in items[:5]) + ("…" if len(items) > 5 else "")
            send_preset(
                "confirm-batch",
                text=(
                    f"🛒 Confirm Fixed-Price Buy ({len(items)} listings)\n"
                    f"• Names: {sample}\n"
                    f"• Total: {format_poa_human(format_micros_to_poa(total_micros))} POA (cap {format_poa_human(format_micros_to_poa(cap_micros))})\n"
                    f"• Expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg, is_resumed = _authorize_batch_run(args, binding)
    if not ok:
        if args.notify:
            notify_process_failed("Batch Fixed Buys", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    sig = hashlib.sha256(
        json.dumps([[x["wallet"], x["auction"], x["amount_poa"]] for x in items], separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:12]
    job_id = f"buyfix_{sig}"
    state_path = Path(args.state_file) if getattr(args, "state_file", None) else (batches_dir() / f"{job_id}.json")
    job_state: Dict[str, Any] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    durable_file = persist_durable_input_file(job_id, src_path)
    already_done = sum(1 for i in range(1, len(items) + 1) if job_state.get(str(i), {}).get("ok"))
    register_resumable_job(
        job_id=job_id,
        job_label="Fixed Buys",
        cmd="buy-fixed-many",
        binding=binding,
        argv=[
            "buy-fixed-many",
            "--listings-file", durable_file,
            "--max-poa", str(args.max_poa),
            "--state-file", str(state_path),
            "--wait-hold", str(wait_hold_s),
        ],
        state_file=str(state_path),
        total=len(items),
        done=already_done,
    )

    started_at = time.time()
    init_eta_s = max(5.0, max(1, len(items) - already_done) * 12.0)
    ec = _wait_escrow_live(
        notify=args.notify,
        max_wait_s=wait_hold_s,
        job_ctx={"job": "Fixed Buys", "done": already_done, "total": len(items), "started_at": started_at},
    )
    write_active_job(job="Fixed Buys", batch_id=job_id, status="running", done=already_done, total=len(items), step="buying", started_at=started_at, eta_s=init_eta_s)
    if args.notify and not is_resumed:
        notify_process_started(f"Fixed Buys ({already_done}/{len(items)})", eta=format_eta(init_eta_s))

    bought = already_done
    failed: List[Dict[str, Any]] = []
    results = [job_state[str(i)] for i in range(1, len(items) + 1) if str(i) in job_state and job_state[str(i)].get("ok")]
    for idx_i, it in enumerate(items, start=1):
        if job_state.get(str(idx_i), {}).get("ok"):
            continue
        if _check_cooperative_control(
            job="Fixed Buys",
            batch_id=job_id,
            done=bought,
            total=len(items),
            failed=len(failed),
            started_at=started_at,
            notify=args.notify,
        ):
            return 0
        _, w = load_wallet(it["wallet"])
        rc, resp, eid, ec = _submit_escrow_with_retry(
            w,
            ec,
            "buy",
            {"auction": it["auction"], "amount": it["amount_poa"]},
            timeout=ESCROW_POST_TIMEOUT_S,
            wait_hold_s=wait_hold_s,
            notify=args.notify,
            job_ctx={"job": "Fixed Buys", "done": bought, "total": len(items), "failed": len(failed), "started_at": started_at},
        )
        ok_buy = 200 <= rc < 300
        err_code = resp.get("code") if isinstance(resp, dict) else rc
        entry = {"name": it["name"], "wallet": it["wallet"], "auction": it["auction"], "amount_poa": it["amount_poa"], "ok": ok_buy, "code": err_code, "entry_id": eid}
        job_state[str(idx_i)] = entry
        _atomic_save(state_path, job_state)
        results.append(entry)
        if ok_buy:
            bought += 1
        else:
            failed.append({"name": it["name"], "wallet": it["wallet"], "code": err_code})
        eta_now = estimate_eta_seconds(
            started_at=started_at,
            completed_this_run=max(1, (bought + len(failed)) - already_done),
            remaining_items=len(items) - (bought + len(failed)),
            fallback_sec_per_item=12.0,
        )
        write_active_job(job="Fixed Buys", batch_id=job_id, status="running", done=bought, total=len(items), step="buying", started_at=started_at, eta_s=eta_now, failed=len(failed))
        update_resumable_progress(job_id, done=bought, total=len(items), failed=len(failed))
        if args.notify and idx_i < len(items) and (idx_i % 5 == 0):
            notify_process_progress("Fixed Buys", done=idx_i, total=len(items), eta=format_eta(eta_now))

    elapsed_str = format_duration_short(time.time() - started_at)
    final_status = "done" if not failed else "partial"
    write_active_job(job="Fixed Buys", batch_id=job_id, status=final_status, done=bought, total=len(items), step="complete", started_at=started_at, eta_s=0, failed=len(failed))
    complete_resumable_job(job_id, status=final_status, done=bought, total=len(items), failed=len(failed))
    out = {"ok": len(failed) == 0, "bought": bought, "total": len(items), "elapsed": elapsed_str, "failed": failed, "results": results, "note": "Fixed buys with autoSettle=true queue 1 payout tx at a time — check via reconcile-orders."}
    print(json.dumps(out, indent=2))
    if args.notify:
        summary = f"{bought}/{len(items)} bought · {elapsed_str}"
        if failed:
            summary += f" · {len(failed)} skipped"
        notify_process_completed("Fixed Buys", summary=summary, preset="reconcile-orders")
    return 0 if not failed else 4


def cmd_status(args: argparse.Namespace) -> int:
    """Unified live status + ETA across batches, external scripts, pending approvals & confirming transfers."""
    import poa_jobs

    snap = poa_jobs.collect_live_snapshot()
    card = poa_jobs.format_jobs_card(snap)
    print(
        json.dumps(
            {
                "ok": True,
                "active": bool(snap.get("has_live_work")),
                "primary_state": snap.get("primary_state"),
                "summary": card.splitlines()[0] if card else "Idle",
                "telegram_card": card,
                "job": snap.get("active_job") or snap.get("last_job"),
                "external_jobs": snap.get("external_jobs") or [],
                "interrupted": snap.get("interrupted") or [],
                "confirming_tx_count": snap.get("confirming_tx_count", 0),
                "confirming_eta": snap.get("confirming_eta", ""),
                "pending_approval_count": len(snap.get("pending_actions") or snap.get("pending_approvals") or []),
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Pipelined Batch Buy, Escrow Funding, Auction Bidding & Multi-Wallet Split Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show active/recent batch job status & estimated time remaining")

    p_bm = sub.add_parser("buy-many", help="Buy multiple domains across wallets in pipelined parallel waves")
    p_bm.add_argument("--plan-file", required=True)
    p_bm.add_argument("--max-poa", required=True)
    p_bm.add_argument("--state-file", default=None)
    p_bm.add_argument("--wave-size", type=int, default=3)
    p_bm.add_argument("--wait-hold", type=int, default=1800)
    p_bm.add_argument("--report-every", type=int, default=10)
    p_bm.add_argument("--dry-run", action="store_true")
    p_bm.add_argument("--confirm", default=None)
    p_bm.add_argument("--resume-job", default=None)
    p_bm.add_argument("--notify", action="store_true")

    p_sp = sub.add_parser("split", help="Fund multiple wallets sequentially with monotonic nonce floor")
    p_sp.add_argument("--from", dest="from_wallet", required=True)
    p_sp.add_argument("--targets-file", required=True)
    p_sp.add_argument("--max-poa", required=True)
    p_sp.add_argument("--state-file", default=None)
    p_sp.add_argument("--dry-run", action="store_true")
    p_sp.add_argument("--confirm", default=None)
    p_sp.add_argument("--resume-job", default=None)
    p_sp.add_argument("--notify", action="store_true")

    p_fe = sub.add_parser("fund-escrow", help="Deposit & detect escrow POA for multiple wallets in parallel waves")
    p_fe.add_argument("--wallets", required=True, help="Comma-separated wallet aliases")
    p_fe.add_argument("--amount", default=None, help="Fixed POA to deposit per wallet")
    p_fe.add_argument("--target-escrow", default=None, help="Top-up each wallet to this escrow POA balance (deposits shortfall only)")
    p_fe.add_argument("--max-poa", required=True, help="Total POA cap across all wallets")
    p_fe.add_argument("--state-file", default=None)
    p_fe.add_argument("--wave-size", type=int, default=3)
    p_fe.add_argument("--wait-hold", type=int, default=1800)
    p_fe.add_argument("--dry-run", action="store_true")
    p_fe.add_argument("--confirm", default=None)
    p_fe.add_argument("--resume-job", default=None)
    p_fe.add_argument("--notify", action="store_true")

    p_bd = sub.add_parser("bid-many", help="Place multiple escrow auction bids in-process with exact schema")
    p_bd.add_argument("--bids-file", required=True)
    p_bd.add_argument("--max-poa", required=True)
    p_bd.add_argument("--state-file", default=None)
    p_bd.add_argument("--wait-hold", type=int, default=1800)
    p_bd.add_argument("--dry-run", action="store_true")
    p_bd.add_argument("--confirm", default=None)
    p_bd.add_argument("--resume-job", default=None)
    p_bd.add_argument("--notify", action="store_true")

    p_bf = sub.add_parser("buy-fixed-many", help="Buy multiple open fixed-price POA listings in-process (replaces buyback.sh.py)")
    p_bf.add_argument("--listings-file", default=None)
    p_bf.add_argument("--items-file", default=None, help="Alias for --listings-file")
    p_bf.add_argument("--max-poa", required=True)
    p_bf.add_argument("--state-file", default=None)
    p_bf.add_argument("--wait-hold", type=int, default=1800)
    p_bf.add_argument("--dry-run", action="store_true")
    p_bf.add_argument("--confirm", default=None)
    p_bf.add_argument("--resume-job", default=None)
    p_bf.add_argument("--notify", action="store_true")

    args = parser.parse_args()
    try:
        if args.cmd == "status":
            return cmd_status(args)
        if args.cmd == "buy-many":
            return cmd_buy_many(args)
        if args.cmd == "split":
            return cmd_split(args)
        if args.cmd == "fund-escrow":
            return cmd_fund_escrow(args)
        if args.cmd == "bid-many":
            return cmd_bid_many(args)
        if args.cmd == "buy-fixed-many":
            return cmd_buy_fixed_many(args)
        return 1
    except EscrowProtocolDriftError as e:
        print(
            json.dumps(
                {
                    "ok": False,
                    "code": e.code,
                    "retryable": False,
                    "retryable_by_wait": False,
                    "resumable": True,
                    "error": redact_secrets(str(e)),
                    "pin_drift": e.drift,
                },
                indent=2,
            )
        )
        return 2
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
