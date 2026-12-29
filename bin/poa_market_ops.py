#!/usr/bin/env python3
"""
poa_market_ops.py — Unified Zero-LLM Bulk Sell, Reprice, Auction, Ladder, Reladder,
Bid-Watch & Paginated Market-Scan Engine for poadomains.link.

Built on `vendor/hermes_tg_kit` (playbook runner, ETA cap, dead-PID guard, button-only
confirm gate) + `poa_batch.py` / `poa_domains_cli.py` (in-process signing, idempotent
hold retries, protocol pin-drift fast-fail, integer-micro floor enforcement).

Replaces ad-hoc /tmp and untracked auction scripts (`auction-open.sh`, `auction-ids.sh`,
`auction-ladder.py`, `auction-reladder.py`, `bid-wave-build.py`, `ladder-market.py`,
`poa_bidwatch.py`) with ONE tested, button-gated, resumable, cooperative-control CLI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))
if (REPO_ROOT / "vendor").is_dir():
    sys.path.insert(0, str(REPO_ROOT / "vendor"))

from hermes_tg_kit.formatters import format_eta as _htk_format_eta
from hermes_tg_kit.http import atomic_write_json, read_json
from hermes_tg_kit.playbook import run_playbook

import poa_batch
import poa_jobs
from poa_confirm import (
    canonical_binding,
    get_state_dir,
    mint_token,
    public_confirm_fields,
    stage_pending_action,
    verify_and_consume,
)
from poa_crypto import format_micros_to_poa, parse_poa_to_micros, redact_secrets
from poa_domains_cli import (
    ESCROW_POST_TIMEOUT_S,
    POA_COUPON_MIN_LISTING_PRICE_MICROS,
    POA_MIN_LISTING_PRICE_MICROS,
    fetch_escrow_available_micros,
    fetch_escrow_capabilities,
    mcp_call,
    require_escrow_ready,
)
from poa_http import format_duration_short, format_escrow_state_human, format_poa_human, short_id
from poa_keys import _load_index as load_wallet_index, load_wallet
from poa_notify import INLINE_PRESETS, notify_process_completed, send_or_edit_progress_card, send_preset
from poa_tx_guard import EscrowProtocolDriftError

SCRIPT_NAME = "poa_market_ops.py"


def _floor_micros_for_name(name: str, kind: str = "fixed") -> int:
    if kind != "sub" and str(name or "").strip().lower().endswith(".coupon"):
        return POA_COUPON_MIN_LISTING_PRICE_MICROS
    return POA_MIN_LISTING_PRICE_MICROS


def _validate_price_micros(name: str, raw_price: str, kind: str = "fixed") -> Tuple[int, str]:
    micros = parse_poa_to_micros(str(raw_price), allow_zero=False)
    floor_m = _floor_micros_for_name(name, kind=kind)
    if micros < floor_m:
        floor_s = format_micros_to_poa(floor_m)
        label = "*.coupon" if floor_m == POA_COUPON_MIN_LISTING_PRICE_MICROS else "standard"
        raise ValueError(
            f"ESCROW_RESERVE: {name} price {format_micros_to_poa(micros)} POA is below the {floor_s} POA {label} minimum."
        )
    return micros, format_micros_to_poa(micros)


def _batches_dir() -> Path:
    d = get_state_dir() / "batches"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _wallet_alias_map() -> Tuple[Dict[str, str], Dict[str, Dict[str, Any]]]:
    """Return `(addr_to_alias, alias_to_wallet_meta)` from local vault index."""
    idx = load_wallet_index()
    wallets = idx.get("wallets") or {}
    a2al: Dict[str, str] = {}
    al2w: Dict[str, Dict[str, Any]] = {}
    if isinstance(wallets, dict):
        for al, w in wallets.items():
            if not isinstance(w, dict):
                continue
            ad = str(w.get("address") or "").strip()
            if al and ad:
                a2al[ad] = str(al)
                al2w[str(al)] = {**w, "alias": str(al)}
    return a2al, al2w


def _load_list_items(
    path: str,
    *,
    default_price: Optional[str] = None,
    price_key: str = "price",
    kind: str = "fixed",
    require_price: bool = True,
) -> List[Dict[str, Any]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        # Allow {"name": "wallet", ...} shorthand map
        rows = [{"name": k, "wallet": v} for k, v in raw.items()]
    elif isinstance(raw, list):
        rows = raw
    else:
        raise ValueError("Input file must be a JSON list or {name: wallet} map.")
    if not rows:
        raise ValueError("Input file is empty.")

    out: List[Dict[str, Any]] = []
    for row in rows:
        if isinstance(row, str):
            item: Dict[str, Any] = {"name": row.strip().lower()}
        elif isinstance(row, dict):
            item = dict(row)
        else:
            raise ValueError(f"Invalid row: {row}")
        name = str(item.get("name") or item.get("parent") or "").strip().lower()
        if not name:
            raise ValueError(f"Row missing 'name': {row}")
        wallet_alias = str(item.get("wallet") or "").strip() or None
        price_val = item.get(price_key) or item.get("price") or item.get("reserve") or default_price
        entry: Dict[str, Any] = {"name": name, "wallet": wallet_alias}
        if item.get("id") or item.get("auction") or item.get("listing"):
            entry["id"] = str(item.get("id") or item.get("auction") or item.get("listing")).strip()
        if require_price:
            if not price_val:
                raise ValueError(f"Row '{name}' missing {price_key} (and no default provided).")
            m, s = _validate_price_micros(name, str(price_val), kind=kind)
            entry["price_micros"] = m
            entry["price_poa"] = s
        out.append(entry)
    return out


def fetch_market_paginated(
    *,
    phase: str = "live",
    kind: str = "all",
    name: Optional[str] = None,
    sort: str = "closes",
    order: str = "asc",
    max_items: int = 0,
    max_pages: int = 40,
) -> List[Dict[str, Any]]:
    """Page MCP `list_poa_auctions` cleanly beyond REST's 50-row cap."""
    items: List[Dict[str, Any]] = []
    cursor: Optional[str] = None
    for _ in range(max_pages):
        args: Dict[str, Any] = {"limit": 100, "sort": sort, "order": order}
        if phase and phase != "all":
            args["phase"] = phase
        if kind and kind != "all":
            args["kind"] = kind
        if name:
            args["name"] = name.strip().lower()
        if cursor:
            args["cursor"] = cursor
        res = None
        for attempt in range(4):
            res = mcp_call("list_poa_auctions", args, timeout=25)
            if res.get("ok"):
                break
            err = json.dumps(res.get("error") or {})
            if "RATE_LIMITED" in err and attempt < 3:
                time.sleep(2 * (attempt + 1))
                continue
            break
        if not res or not res.get("ok"):
            break
        data = res.get("data") or {}
        batch = data.get("items") or []
        items.extend(x for x in batch if isinstance(x, dict))
        if max_items > 0 and len(items) >= max_items:
            return items[:max_items]
        cursor = data.get("nextCursor")
        if not cursor or not batch:
            break
    return items


def _find_owner_alias(name: str, addr2alias: Dict[str, str], hint_alias: Optional[str] = None) -> Optional[str]:
    if hint_alias:
        return hint_alias
    res = mcp_call("resolve_domain", {"name": name}, timeout=20)
    deed = ((res.get("data") or {}).get("deed") or {}) if res.get("ok") else {}
    return addr2alias.get(str(deed.get("owner") or ""))


def _find_market_item_for(name: str, *, kind: Optional[str] = None, phase: str = "live") -> Optional[Dict[str, Any]]:
    rows = fetch_market_paginated(phase=phase, kind=kind or "all", name=name, max_items=5, max_pages=1)
    for it in rows:
        if str(it.get("name") or "").lower() == name.lower():
            return it
    return None


def _sig_id(prefix: str, payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{prefix}_{hashlib.sha256(raw).hexdigest()[:12]}"


def _stage_and_reply(
    *,
    op: str,
    summary: str,
    argv: List[str],
    binding: Dict[str, Any],
    amount_poa: str = "0",
    extra: Optional[Dict[str, Any]] = None,
    notify: bool = False,
) -> int:
    tok = mint_token(binding, ttl_s=900, summary=summary)
    staged_ok = bool(
        stage_pending_action(
            token=tok["confirm_token"],
            script=SCRIPT_NAME,
            argv=argv,
            summary=summary,
            kind="batch",
            op=op,
            wallet_alias="multi",
            target=op,
            amount_poa=amount_poa,
            expires_at=int(tok["expires_at"]),
            background=True,
        )
    )
    out: Dict[str, Any] = {
        "ok": True,
        "dry_run": True,
        "op": op,
        "summary": summary,
        **(extra or {}),
        **public_confirm_fields(tok, staged=staged_ok),
        "expires_at": tok["expires_at"],
    }
    print(json.dumps(out, indent=2))
    if notify:
        send_preset("confirm-batch", text=f"⚙️ Confirm {summary}\n• Runs detached in background with Pause/Stop & live ETA.")
    return 0


def _update_card_safe(job_name: str, done: int, total: int, step: str, status: str, failed: int, started_at: float) -> None:
    try:
        poa_jobs.record_external_job(
            job=job_name,
            done=done,
            total=total,
            step=step,
            status=status,
            failed=failed,
            started_at=started_at,
            pid=os.getpid(),
        )
        snap = poa_jobs.collect_live_snapshot()
        send_or_edit_progress_card(poa_jobs.format_jobs_card(snap), inline_rows=poa_jobs.recommend_inline_rows(snap))
    except Exception:
        pass


def _authorize(args: argparse.Namespace, binding: Dict[str, Any]) -> Tuple[bool, str, str]:
    return verify_and_consume(args.confirm, binding)


# ── Read-Only Commands ───────────────────────────────────────────────────────


def cmd_market_dump(args: argparse.Namespace) -> int:
    rows = fetch_market_paginated(
        phase=args.phase,
        kind=args.kind,
        name=args.name,
        sort=args.sort,
        order=args.order,
        max_items=args.limit,
    )
    if args.wallet_owned:
        a2al, _ = _wallet_alias_map()
        rows = [
            r for r in rows
            if str(r.get("seller") or "") in a2al or str((r.get("high") or {}).get("payer") or "") in a2al
        ]
    if args.out:
        Path(args.out).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    if args.card:
        if not rows:
            print(f"🟢 No matching {args.phase} {args.kind} items.")
            return 0
        lines = [f"🏷️ Market ({args.phase}, {len(rows)} items)"]
        for r in rows[:10]:
            nm = r.get("name") or short_id(str(r.get("id") or ""))
            hi = (r.get("high") or {}).get("amount") or r.get("price") or "?"
            lines.append(f"• {nm}: {format_poa_human(str(hi))} POA ({r.get('kind')})")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "count": len(rows), "items": rows}, indent=2))
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    a2al, al2w = _wallet_alias_map()
    targets = [args.wallet] if args.wallet else sorted(al2w.keys())
    owned: List[Dict[str, Any]] = []
    for al in targets:
        w = al2w.get(al)
        if not w:
            continue
        res = mcp_call("lookup_account", {"query": w["address"], "includeNames": True}, timeout=20)
        names = ((res.get("data") or {}).get("names") or []) if res.get("ok") else []
        for nm in names:
            n_str = nm.get("name") if isinstance(nm, dict) else str(nm)
            if n_str:
                owned.append({"name": n_str.lower(), "wallet": al, "address": w["address"]})
    live = fetch_market_paginated(phase="live", kind="all", max_items=0)
    by_name: Dict[str, Dict[str, Any]] = {str(x.get("name") or "").lower(): x for x in live}
    for row in owned:
        it = by_name.get(row["name"])
        if it:
            row["market_status"] = it.get("status")
            row["market_kind"] = it.get("kind")
            row["market_id"] = it.get("id")
            row["price_poa"] = (it.get("high") or {}).get("amount") or it.get("price")
        else:
            row["market_status"] = "UNLISTED"
    if args.out:
        Path(args.out).write_text(json.dumps(owned, indent=2) + "\n", encoding="utf-8")
    if args.card:
        unlisted = sum(1 for r in owned if r["market_status"] == "UNLISTED")
        aucs = sum(1 for r in owned if r.get("market_kind") == "auction")
        fixed = sum(1 for r in owned if r.get("market_kind") == "fixed")
        print(f"💼 Inventory: {len(owned)} domains across {len(targets)} wallet(s)\n• Unlisted: {unlisted} · Auctions: {aucs} · Fixed: {fixed}")
        return 0
    print(json.dumps({"ok": True, "count": len(owned), "items": owned}, indent=2))
    return 0


def cmd_bid_wave(args: argparse.Namespace) -> int:
    """Build a round-robin bids.json from owned map/list + live auction IDs (never bids own listing)."""
    wallets = [w.strip() for w in args.wallets.split(",") if w.strip()]
    if not wallets:
        raise ValueError("Provide --wallets 'W1,W2,...'")
    _, amt_str = _validate_price_micros("bid", str(args.amount), kind="fixed")
    a2al, _ = _wallet_alias_map()
    raw = json.loads(Path(args.plan_file).read_text(encoding="utf-8"))
    owner_map: Dict[str, str] = {}
    if isinstance(raw, dict):
        owner_map = {str(k).strip().lower(): str(v).strip() for k, v in raw.items()}
    elif isinstance(raw, list):
        for r in raw:
            if isinstance(r, dict) and r.get("name"):
                owner_map[str(r["name"]).strip().lower()] = str(r.get("wallet") or "")
            elif isinstance(r, str):
                owner_map[r.strip().lower()] = ""

    live = fetch_market_paginated(phase="live", kind="auction", max_items=0)
    rows: List[Dict[str, Any]] = []
    skipped_self = 0
    idx = 0
    for it in live:
        nm = str(it.get("name") or "").strip().lower()
        if owner_map and nm not in owner_map:
            continue
        seller_alias = owner_map.get(nm) or a2al.get(str(it.get("seller") or ""), "")
        high_alias = a2al.get(str((it.get("high") or {}).get("payer") or ""), "")
        pick = None
        for off in range(len(wallets)):
            cand = wallets[(idx + off) % len(wallets)]
            if cand != seller_alias and cand != high_alias:
                pick = cand
                break
        if not pick:
            skipped_self += 1
            continue
        idx += 1
        rows.append({"wallet": pick, "auction": it["id"], "name": nm, "amount": amt_str})
    Path(args.out).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "count": len(rows), "skipped_no_other_wallet": skipped_self, "out": args.out}, indent=2))
    return 0


# ── Bulk Listing / Auction Open / Reprice / Cancel / List-Sub ────────────────


def _cmd_bulk_list_or_open(args: argparse.Namespace, *, action: str) -> int:
    price_key = "reserve" if action == "open" else "price"
    default_p = args.default_reserve if action == "open" else args.default_price
    items = _load_list_items(args.items_file, default_price=default_p, price_key=price_key, kind="fixed", require_price=True)
    op = f"batch_{action}_many"
    binding = canonical_binding(
        op=op,
        wallet_alias="multi",
        actor="multi",
        target=f"{len(items)}_{action}",
        amount_micros=0,
        params={"items": [[x["name"], x.get("wallet") or "", x["price_poa"]] for x in items]},
    )
    label = "Bulk Auctions Open" if action == "open" else "Bulk List for Sale"
    if args.dry_run or not args.confirm:
        argv = [f"{action}-many", "--items-file", str(Path(args.items_file).resolve()), "--wait-hold", str(args.wait_hold)]
        if default_p:
            argv.extend([f"--default-{price_key}", str(default_p)])
        return _stage_and_reply(
            op=op,
            summary=f"{label}: {len(items)} domain(s)",
            argv=argv,
            binding=binding,
            extra={"count": len(items), "sample": items[:5]},
            notify=args.notify,
        )
    ok, code, msg = _authorize(args, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    a2al, _ = _wallet_alias_map()
    ec = poa_batch._wait_escrow_live(notify=args.notify, max_wait_s=args.wait_hold)
    job_id = _sig_id(action, [[x["name"], x["price_poa"]] for x in items])
    state_path = Path(args.state_file) if args.state_file else (_batches_dir() / f"{job_id}.json")
    started_at = time.time()

    def _step(it: Dict[str, Any], _st: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal ec
        owner = _find_owner_alias(it["name"], a2al, it.get("wallet"))
        if not owner:
            return {"status": "failed", "code": "OWNER_NOT_IN_VAULT", "reason": "owner wallet not found locally"}
        _, wallet = load_wallet(owner)
        params = {"name": it["name"], price_key: it["price_poa"]}
        rc, resp, eid, ec = poa_batch._submit_escrow_with_retry(
            wallet, ec, action, params, timeout=ESCROW_POST_TIMEOUT_S, wait_hold_s=args.wait_hold, notify=args.notify
        )
        if 200 <= rc < 300:
            return {"status": "done", "wallet": owner, "price_poa": it["price_poa"], "entry_id": eid}
        err_code = str(resp.get("code") or "") if isinstance(resp, dict) else str(rc)
        if err_code in ("ESCROW_TITLE_RESERVED", "ALREADY_LISTED", "ESCROW_ALREADY_LISTED"):
            return {"status": "skipped", "code": err_code, "reason": "already listed/reserved in escrow"}
        return {"status": "failed", "code": err_code, "reason": redact_secrets(str(resp)[:160])}

    res = run_playbook(
        _htk_cfg(),
        job_name=label,
        items=items,
        key_fn=lambda it: it["name"],
        step_fn=_step,
        state_path=state_path,
        progress_every=5,
        on_update=(lambda r: _update_card_safe(label, r["done"], r["total"], r["step"], r["status"], r["failed"], started_at)) if args.notify else None,
        control_reader=lambda: str(poa_jobs.read_job_control().get("action") or "run"),
        control_clearer=lambda: poa_jobs.set_job_control("run"),
    )
    print(json.dumps({"state_file": str(state_path), **res.to_dict()}, indent=2))
    if args.notify:
        notify_process_completed(label, summary=f"{res.done} ok · {res.skipped} skipped · {res.failed} failed")
    return 0 if res.ok else 4


def cmd_list_sub_many(args: argparse.Namespace) -> int:
    items = _load_list_items(args.items_file, default_price=args.default_price, price_key="price", kind="sub", require_price=True)
    op = "batch_list_sub_many"
    binding = canonical_binding(
        op=op, wallet_alias="multi", actor="multi", target=f"{len(items)}_subnames", amount_micros=0,
        params={"items": [[x["name"], x.get("wallet") or "", x["price_poa"]] for x in items]},
    )
    label = "Bulk Subname Listings"
    if args.dry_run or not args.confirm:
        argv = ["list-sub-many", "--items-file", str(Path(args.items_file).resolve()), "--wait-hold", str(args.wait_hold)]
        if args.default_price:
            argv.extend(["--default-price", str(args.default_price)])
        return _stage_and_reply(op=op, summary=f"{label}: {len(items)} root(s)", argv=argv, binding=binding, extra={"count": len(items)}, notify=args.notify)
    ok, code, msg = _authorize(args, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    a2al, _ = _wallet_alias_map()
    ec = poa_batch._wait_escrow_live(notify=args.notify, max_wait_s=args.wait_hold)
    state_path = Path(args.state_file) if args.state_file else (_batches_dir() / f"{_sig_id('sublist', items)}.json")
    started_at = time.time()

    def _step(it: Dict[str, Any], _st: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal ec
        owner = _find_owner_alias(it["name"], a2al, it.get("wallet"))
        if not owner:
            return {"status": "failed", "code": "OWNER_NOT_IN_VAULT"}
        _, wallet = load_wallet(owner)
        rc, resp, eid, ec = poa_batch._submit_escrow_with_retry(
            wallet, ec, "list-sub", {"parent": it["name"], "price": it["price_poa"]}, wait_hold_s=args.wait_hold, notify=args.notify
        )
        if 200 <= rc < 300:
            return {"status": "done", "wallet": owner, "price_poa": it["price_poa"], "entry_id": eid}
        err_code = str(resp.get("code") or "") if isinstance(resp, dict) else str(rc)
        return {"status": "failed", "code": err_code, "reason": redact_secrets(str(resp)[:160])}

    res = run_playbook(
        _htk_cfg(), job_name=label, items=items, key_fn=lambda it: it["name"], step_fn=_step, state_path=state_path,
        progress_every=5,
        on_update=(lambda r: _update_card_safe(label, r["done"], r["total"], r["step"], r["status"], r["failed"], started_at)) if args.notify else None,
        control_reader=lambda: str(poa_jobs.read_job_control().get("action") or "run"),
        control_clearer=lambda: poa_jobs.set_job_control("run"),
    )
    print(json.dumps({"state_file": str(state_path), **res.to_dict()}, indent=2))
    return 0 if res.ok else 4


def cmd_cancel_many(args: argparse.Namespace) -> int:
    items = _load_list_items(args.items_file, kind=args.kind, require_price=False)
    op = "batch_cancel_many"
    binding = canonical_binding(
        op=op, wallet_alias="multi", actor="multi", target=f"{len(items)}_{args.kind}", amount_micros=0,
        params={"kind": args.kind, "items": [[x["name"], x.get("wallet") or "", x.get("id") or ""] for x in items]},
    )
    label = f"Bulk Cancel ({args.kind})"
    if args.dry_run or not args.confirm:
        return _stage_and_reply(
            op=op, summary=f"{label}: {len(items)} item(s)",
            argv=["cancel-many", "--items-file", str(Path(args.items_file).resolve()), "--kind", args.kind, "--wait-hold", str(args.wait_hold)],
            binding=binding, extra={"count": len(items)}, notify=args.notify,
        )
    ok, code, msg = _authorize(args, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    a2al, _ = _wallet_alias_map()
    ec = fetch_escrow_capabilities()
    state_path = Path(args.state_file) if args.state_file else (_batches_dir() / f"{_sig_id('cancel', [args.kind, items])}.json")
    started_at = time.time()

    def _step(it: Dict[str, Any], _st: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal ec
        action = "cancel-sub" if args.kind == "sub" else "cancel"
        target_id = it.get("id")
        if not target_id and args.kind != "sub":
            mkt = _find_market_item_for(it["name"], kind=None if args.kind == "all" else args.kind, phase="live")
            if not mkt:
                return {"status": "skipped", "reason": "no open listing found"}
            target_id = mkt.get("id")
        if not target_id:
            return {"status": "failed", "code": "MISSING_LISTING_ID"}
        owner = _find_owner_alias(it["name"], a2al, it.get("wallet"))
        if not owner:
            return {"status": "failed", "code": "OWNER_NOT_IN_VAULT"}
        _, wallet = load_wallet(owner)
        key = "listing" if args.kind == "sub" else "auction"
        rc, resp, _, ec = poa_batch._submit_escrow_with_retry(wallet, ec, action, {key: target_id}, wait_hold_s=args.wait_hold, notify=args.notify)
        if 200 <= rc < 300:
            return {"status": "done", "id": target_id}
        return {"status": "failed", "code": str(resp.get("code") if isinstance(resp, dict) else rc), "reason": redact_secrets(str(resp)[:160])}

    res = run_playbook(
        _htk_cfg(), job_name=label, items=items, key_fn=lambda it: it["name"], step_fn=_step, state_path=state_path,
        progress_every=5,
        on_update=(lambda r: _update_card_safe(label, r["done"], r["total"], r["step"], r["status"], r["failed"], started_at)) if args.notify else None,
        control_reader=lambda: str(poa_jobs.read_job_control().get("action") or "run"),
        control_clearer=lambda: poa_jobs.set_job_control("run"),
    )
    print(json.dumps({"state_file": str(state_path), **res.to_dict()}, indent=2))
    return 0 if res.ok else 4


def cmd_reprice_many(args: argparse.Namespace) -> int:
    items = _load_list_items(args.items_file, default_price=args.default_price, price_key="price", kind=args.kind, require_price=True)
    op = "batch_reprice_many"
    binding = canonical_binding(
        op=op, wallet_alias="multi", actor="multi", target=f"{len(items)}_reprice", amount_micros=0,
        params={"kind": args.kind, "items": [[x["name"], x.get("wallet") or "", x["price_poa"]] for x in items]},
    )
    label = "Bulk Reprice"
    if args.dry_run or not args.confirm:
        argv = ["reprice-many", "--items-file", str(Path(args.items_file).resolve()), "--kind", args.kind, "--wait-hold", str(args.wait_hold)]
        if args.default_price:
            argv.extend(["--default-price", str(args.default_price)])
        return _stage_and_reply(op=op, summary=f"{label}: {len(items)} domain(s)", argv=argv, binding=binding, extra={"count": len(items), "sample": items[:5]}, notify=args.notify)
    ok, code, msg = _authorize(args, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    a2al, _ = _wallet_alias_map()
    ec = poa_batch._wait_escrow_live(notify=args.notify, max_wait_s=args.wait_hold)
    state_path = Path(args.state_file) if args.state_file else (_batches_dir() / f"{_sig_id('reprice', [args.kind, items])}.json")
    started_at = time.time()

    def _step(it: Dict[str, Any], _st: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal ec
        owner = _find_owner_alias(it["name"], a2al, it.get("wallet"))
        if not owner:
            return {"status": "failed", "code": "OWNER_NOT_IN_VAULT"}
        _, wallet = load_wallet(owner)
        # Cancel existing listing if open
        cancel_id = it.get("id")
        if args.kind == "fixed" and not cancel_id:
            mkt = _find_market_item_for(it["name"], kind="fixed", phase="live")
            if mkt:
                cancel_id = mkt.get("id")
        if cancel_id:
            c_act = "cancel-sub" if args.kind == "sub" else "cancel"
            c_key = "listing" if args.kind == "sub" else "auction"
            rc_c, resp_c, _, ec = poa_batch._submit_escrow_with_retry(wallet, ec, c_act, {c_key: cancel_id}, wait_hold_s=args.wait_hold)
            if not (200 <= rc_c < 300):
                return {"status": "failed", "code": f"CANCEL_{rc_c}", "reason": redact_secrets(str(resp_c)[:140])}
        l_act = "list-sub" if args.kind == "sub" else "list"
        l_params = {"parent": it["name"], "price": it["price_poa"]} if args.kind == "sub" else {"name": it["name"], "price": it["price_poa"]}
        rc_l, resp_l, eid, ec = poa_batch._submit_escrow_with_retry(wallet, ec, l_act, l_params, wait_hold_s=args.wait_hold)
        if 200 <= rc_l < 300:
            return {"status": "done", "wallet": owner, "price_poa": it["price_poa"], "entry_id": eid}
        return {"status": "failed", "code": str(resp_l.get("code") if isinstance(resp_l, dict) else rc_l), "reason": redact_secrets(str(resp_l)[:160])}

    res = run_playbook(
        _htk_cfg(), job_name=label, items=items, key_fn=lambda it: it["name"], step_fn=_step, state_path=state_path,
        progress_every=5,
        on_update=(lambda r: _update_card_safe(label, r["done"], r["total"], r["step"], r["status"], r["failed"], started_at)) if args.notify else None,
        control_reader=lambda: str(poa_jobs.read_job_control().get("action") or "run"),
        control_clearer=lambda: poa_jobs.set_job_control("run"),
    )
    print(json.dumps({"state_file": str(state_path), **res.to_dict()}, indent=2))
    return 0 if res.ok else 4


# ── Ladder, Reladder & Rotating Bid Watch ────────────────────────────────────


def _load_name_set(path: str) -> List[str]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        return sorted({str(k).strip().lower() for k in raw.keys() if k})
    if isinstance(raw, list):
        names = []
        for r in raw:
            if isinstance(r, str):
                names.append(r.strip().lower())
            elif isinstance(r, dict) and r.get("name"):
                names.append(str(r["name"]).strip().lower())
        return sorted({n for n in names if n})
    raise ValueError("Names/plan file must be a JSON list or {name: wallet} map.")


def _check_pause_or_stop(label: str, done: int, total: int, step: str, started_at: float, notify: bool) -> bool:
    """Hold in-place on `pause`, return True to exit cleanly on `stop`."""
    act = str(poa_jobs.read_job_control().get("action") or "run")
    if act == "stop":
        poa_jobs.set_job_control("run")
        if notify:
            _update_card_safe(label, done, total, "stopped by user", "partial", 0, started_at)
        return True
    if act == "pause":
        if notify:
            _update_card_safe(label, done, total, f"paused ({step})", "paused_hold", 0, started_at)
        while True:
            time.sleep(5)
            cur = str(poa_jobs.read_job_control().get("action") or "run")
            if cur == "stop":
                poa_jobs.set_job_control("run")
                if notify:
                    _update_card_safe(label, done, total, "stopped by user", "partial", 0, started_at)
                return True
            if cur == "run":
                if notify:
                    _update_card_safe(label, done, total, step, "running", 0, started_at)
                return False
    return False


def cmd_reladder(args: argparse.Namespace) -> int:
    """Unified resumable auction reladder (re-list settled + escalate open + wait wave close)."""
    names = _load_name_set(args.names_file)
    cap_micros, cap_poa = _validate_price_micros("cap", str(args.cap), kind="fixed")
    max_poa_micros = parse_poa_to_micros(str(args.max_poa), allow_zero=False)
    cap_f = cap_micros / 1_000_000.0
    op = "batch_reladder"
    step_s = f"{float(args.step):.6f}"
    big_step_s = f"{float(args.big_step):.6f}"
    binding = canonical_binding(
        op=op, wallet_alias="multi", actor="multi", target=f"{len(names)}_reladder", amount_micros=max_poa_micros,
        params={"names_count": len(names), "cap": cap_poa, "rounds": int(args.rounds), "step": step_s, "big_step": big_step_s},
    )
    label = "Auction Reladder"
    if args.dry_run or not args.confirm:
        argv = [
            "reladder", "--names-file", str(Path(args.names_file).resolve()),
            "--cap", str(args.cap), "--max-poa", str(args.max_poa),
            "--rounds", str(args.rounds), "--step", step_s, "--big-step", big_step_s,
            "--wait-min", str(args.wait_min), "--wait-hold", str(args.wait_hold),
        ]
        if args.state_file:
            argv.extend(["--state-file", str(Path(args.state_file).resolve())])
        return _stage_and_reply(
            op=op,
            summary=f"{label}: {len(names)} domains up to {format_poa_human(cap_poa)} POA (max spend {format_poa_human(format_micros_to_poa(max_poa_micros))} POA)",
            argv=argv, binding=binding, amount_poa=format_poa_human(format_micros_to_poa(max_poa_micros)),
            extra={"name_count": len(names), "cap_poa": cap_poa, "rounds": args.rounds}, notify=args.notify,
        )
    ok, code, msg = _authorize(args, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    a2al, al2w = _wallet_alias_map()
    state_path = Path(args.state_file) if args.state_file else (_batches_dir() / f"{_sig_id('reladder', [names, cap_poa])}.json")
    state: Dict[str, Any] = read_json(state_path, {}) or {}
    started_at = time.time()
    spent_total_micros = int(state.get("_spent_micros") or 0)

    for rnd in range(1, args.rounds + 1):
        if _check_pause_or_stop(label, 0, len(names), f"round {rnd}: scanning", started_at, args.notify):
            return 0
        ec = poa_batch._wait_escrow_live(notify=args.notify, max_wait_s=args.wait_hold)
        live_by_name = {str(x.get("name") or "").lower(): x for x in fetch_market_paginated(phase="live", kind="all", max_items=0)}
        at_cap = 0
        listed = 0
        bids_placed = 0
        reserved_skips = 0
        order = list(names)
        random.shuffle(order)

        for idx, nm in enumerate(order, start=1):
            if idx % 10 == 0 and _check_pause_or_stop(label, at_cap + listed + bids_placed, len(names), f"round {rnd}: {listed} listed, {bids_placed} bids", started_at, args.notify):
                return 0
            st = state.get(nm) if isinstance(state.get(nm), dict) else {"price": 121.0, "round": 0}
            if float(st.get("price") or 0) >= cap_f:
                at_cap += 1
                continue
            it = live_by_name.get(nm)
            high = float(((it or {}).get("high") or {}).get("amount") or st.get("price") or 121.0)
            mult = args.big_step if random.random() < 0.5 else args.step
            target = round(min(cap_f, max(121.0, high * mult)), 6)
            if it and it.get("status") == "OPEN":
                nxt = float(it.get("minimumNextBid") or target)
                amt = round(min(cap_f, max(target, nxt)), 6)
                amt_m = parse_poa_to_micros(f"{amt:.6f}", allow_zero=False)
                if amt <= high or (spent_total_micros + amt_m) > max_poa_micros:
                    continue
                high_alias = a2al.get(str((it.get("high") or {}).get("payer") or ""), "")
                seller_alias = a2al.get(str(it.get("seller") or ""), "")
                cand = next((al for al in sorted(al2w.keys()) if al != high_alias and al != seller_alias), None)
                if not cand:
                    continue
                _, w = load_wallet(cand)
                if fetch_escrow_available_micros(w, ec) < amt_m:
                    continue
                rc, resp, _, ec = poa_batch._submit_escrow_with_retry(w, ec, "bid", {"auction": it["id"], "amount": f"{amt:.6f}"}, wait_hold_s=args.wait_hold)
                if 200 <= rc < 300:
                    bids_placed += 1
                    spent_total_micros += amt_m
                    state["_spent_micros"] = spent_total_micros
                    state[nm] = {"price": amt, "round": rnd, "last_action": "bid", "wallet": cand}
                    atomic_write_json(state_path, state)
            elif not it or it.get("status") == "COMPLETE":
                if int(st.get("round") or 0) == rnd:
                    continue
                owner = _find_owner_alias(nm, a2al)
                if not owner:
                    continue
                _, w = load_wallet(owner)
                rc, resp, _, ec = poa_batch._submit_escrow_with_retry(w, ec, "list", {"name": nm, "price": f"{target:.6f}"}, wait_hold_s=args.wait_hold)
                if 200 <= rc < 300:
                    listed += 1
                    state[nm] = {"price": target, "round": rnd, "last_action": "list", "wallet": owner}
                    atomic_write_json(state_path, state)
                elif isinstance(resp, dict) and str(resp.get("code") or "") == "ESCROW_TITLE_RESERVED":
                    reserved_skips += 1
        if args.notify:
            _update_card_safe(label, at_cap + listed + bids_placed, len(names), f"round {rnd}: {listed} listed, {bids_placed} bids ({reserved_skips} reserved)", "running", 0, started_at)
        if at_cap >= len(names) or spent_total_micros >= max_poa_micros or rnd == args.rounds:
            break
        wait_ticks = max(1, int(args.wait_min * 6))
        for _ in range(wait_ticks):
            if _check_pause_or_stop(label, at_cap + listed + bids_placed, len(names), f"round {rnd}: waiting wave close", started_at, args.notify):
                return 0
            time.sleep(10)

    if args.notify:
        _update_card_safe(label, len(names), len(names), "complete", "done", 0, started_at)
        notify_process_completed(label, summary=f"Done · {format_poa_human(format_micros_to_poa(spent_total_micros))} POA bid")
    print(json.dumps({"ok": True, "state_file": str(state_path), "spent_poa": format_micros_to_poa(spent_total_micros)}, indent=2))
    return 0


def cmd_bidwatch(args: argparse.Namespace) -> int:
    """Config-driven rotating bidder watch up to hard cap per auction (replaces hardcoded poa_bidwatch.py)."""
    plan: Dict[str, List[str]] = json.loads(Path(args.plan_file).read_text(encoding="utf-8"))
    if not isinstance(plan, dict) or not plan:
        raise ValueError("Plan file must be a JSON object: {\"domain\": [\"W1\", \"W2\", ...]}")
    cap_micros, cap_poa = _validate_price_micros("cap", str(args.cap), kind="fixed")
    max_poa_micros = parse_poa_to_micros(str(args.max_poa), allow_zero=False)
    op = "batch_bidwatch"
    binding = canonical_binding(
        op=op, wallet_alias="multi", actor="multi", target=f"{len(plan)}_bidwatch", amount_micros=max_poa_micros,
        params={"plan": plan, "cap": cap_poa},
    )
    if args.dry_run or not args.confirm:
        return _stage_and_reply(
            op=op,
            summary=f"Bidwatch: {len(plan)} auction(s) capped at {format_poa_human(cap_poa)} POA each",
            argv=["bidwatch", "--plan-file", str(Path(args.plan_file).resolve()), "--cap", str(args.cap), "--max-poa", str(args.max_poa), "--wait-hold", str(args.wait_hold)],
            binding=binding, amount_poa=format_poa_human(format_micros_to_poa(max_poa_micros)), notify=args.notify,
        )
    ok, code, msg = _authorize(args, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    a2al, _ = _wallet_alias_map()
    ec = poa_batch._wait_escrow_live(notify=args.notify, max_wait_s=args.wait_hold)
    rot_path = Path(args.state_file) if args.state_file else (get_state_dir() / "bidwatch_state.json")
    rot: Dict[str, Any] = read_json(rot_path, {}) or {}
    live = {str(x.get("name") or "").lower(): x for x in fetch_market_paginated(phase="live", kind="auction", max_items=0)}
    placed = []
    spent_m = 0
    for nm, wallets in plan.items():
        it = live.get(nm.strip().lower())
        if not it or not wallets:
            continue
        nxt = float(it.get("minimumNextBid") or 0)
        if nxt <= 0:
            continue
        amt_m = parse_poa_to_micros(f"{nxt:.6f}", allow_zero=False)
        if amt_m > cap_micros or (spent_m + amt_m) > max_poa_micros:
            continue
        high_al = a2al.get(str((it.get("high") or {}).get("payer") or ""), "")
        seller_al = a2al.get(str(it.get("seller") or ""), "")
        if high_al in wallets:
            continue
        turn = int(rot.get(nm) or 0)
        pick = next((wallets[(turn + i) % len(wallets)] for i in range(len(wallets)) if wallets[(turn + i) % len(wallets)] != seller_al), None)
        if not pick:
            continue
        _, w = load_wallet(pick)
        rc, resp, eid, ec = poa_batch._submit_escrow_with_retry(w, ec, "bid", {"auction": it["id"], "amount": format_micros_to_poa(amt_m)}, wait_hold_s=args.wait_hold)
        if 200 <= rc < 300:
            spent_m += amt_m
            rot[nm] = turn + 1
            atomic_write_json(rot_path, rot)
            placed.append({"name": nm, "wallet": pick, "amount_poa": format_micros_to_poa(amt_m), "entry_id": eid})
    print(json.dumps({"ok": True, "placed": placed, "spent_poa": format_micros_to_poa(spent_m)}, indent=2))
    return 0


def _htk_cfg():
    from hermes_tg_kit.config import KitConfig

    return KitConfig(app_name="poa-domains", callback_prefix="pda", token_prefix="pdt1_", state_dir=get_state_dir())


def cmd_escrow_report(args: argparse.Namespace) -> int:
    """Parallel escrow balance report across vaulted wallets (replaces escrow_report.py)."""
    a2al, al2w = _wallet_alias_map()
    if getattr(args, "wallets", None):
        aliases = [w.strip() for w in str(args.wallets).split(",") if w.strip()]
    else:
        aliases = sorted(al2w.keys())
    if getattr(args, "include_poaswap", False):
        ps_dir = Path.home() / ".poaswap" / "wallets"
        if ps_dir.is_dir():
            for fp in sorted(ps_dir.glob("k*.json")):
                al = fp.stem
                if al not in aliases:
                    aliases.append(al)

    ec = fetch_escrow_capabilities()
    from poa_domains_cli import fetch_escrow_summary

    def _check_one(al: str) -> Dict[str, Any]:
        try:
            _, wdoc = load_wallet(al)
        except Exception:
            fb = Path.home() / ".poaswap" / "wallets" / f"{al}.json"
            if not fb.is_file():
                return {"wallet": al, "ok": False, "available_poa": "0.000000", "locked_poa": "0.000000", "error": "missing"}
            wdoc = json.loads(fb.read_text(encoding="utf-8"))
        summ = fetch_escrow_summary(wdoc, ec)
        return {
            "wallet": al,
            "ok": bool(summ.get("ok")),
            "available_poa": str(summ.get("available_poa") or "0.000000"),
            "available_micros": int(summ.get("available_micros") or 0),
            "locked_poa": str(summ.get("locked_poa") or "0.000000"),
            "locked_micros": int(summ.get("locked_micros") or 0),
            "refund_poa": str(summ.get("refund_poa") or "0.000000"),
            "refund_micros": int(summ.get("refund_micros") or 0),
        }

    with ThreadPoolExecutor(max_workers=min(6, max(1, len(aliases)))) as ex:
        rows = list(ex.map(_check_one, aliases))

    tot_avail = sum(int(r.get("available_micros") or 0) for r in rows if r.get("ok"))
    tot_locked = sum(int(r.get("locked_micros") or 0) for r in rows if r.get("ok"))
    tot_refund = sum(int(r.get("refund_micros") or 0) for r in rows if r.get("ok"))
    nonzero = [r for r in rows if int(r.get("available_micros") or 0) > 0 or int(r.get("locked_micros") or 0) > 0]
    card_lines = [
        f"🪙 Escrow Report ({len(rows)} wallets · {len(nonzero)} funded)",
        f"• Available: {format_poa_human(format_micros_to_poa(tot_avail))} POA · Locked: {format_poa_human(format_micros_to_poa(tot_locked))} POA",
    ]
    if tot_refund > 0:
        card_lines.append(f"• Pending refunds: {format_poa_human(format_micros_to_poa(tot_refund))} POA")
    for r in sorted(nonzero, key=lambda x: int(x.get("available_micros") or 0), reverse=True)[:12]:
        lk = f" (locked {format_poa_human(r['locked_poa'])})" if int(r.get("locked_micros") or 0) > 0 else ""
        card_lines.append(f"  · {r['wallet']}: {format_poa_human(r['available_poa'])} POA{lk}")
    card = "\n".join(card_lines)
    if getattr(args, "card", False):
        print(card)
        return 0
    print(json.dumps({
        "ok": True,
        "wallet_count": len(rows),
        "funded_count": len(nonzero),
        "total_available_poa": format_micros_to_poa(tot_avail),
        "total_locked_poa": format_micros_to_poa(tot_locked),
        "total_refund_poa": format_micros_to_poa(tot_refund),
        "wallets": rows,
        "telegram_card": card,
    }, indent=2))
    return 0


def cmd_holdings_summary(args: argparse.Namespace) -> int:
    """Group held root domains & subdomains across wallets (replaces domain_holdings/roots/subs.py)."""
    from collections import defaultdict
    from poa_domains_cli import rest_request

    _, al2w = _wallet_alias_map()
    if getattr(args, "wallets", None):
        targets = [(w.strip(), al2w[w.strip()]["address"]) for w in str(args.wallets).split(",") if w.strip() in al2w]
    else:
        targets = sorted((al, meta["address"]) for al, meta in al2w.items())
    if getattr(args, "include_poaswap", False):
        seen_al = {al for al, _ in targets}
        ps_dir = Path.home() / ".poaswap" / "wallets"
        if ps_dir.is_dir():
            for fp in sorted(ps_dir.glob("k*.json")):
                if fp.stem not in seen_al:
                    try:
                        ad = json.loads(fp.read_text(encoding="utf-8")).get("address")
                        if ad:
                            targets.append((fp.stem, str(ad)))
                    except Exception:
                        pass

    def _query_owner(item: Tuple[str, str]) -> Tuple[str, List[str], Optional[str]]:
        al, ad = item
        res = mcp_call("owner_domains", {"owner": ad})
        if not res.get("ok"):
            code, data = rest_request("GET", "/v1/owner", query={"address": ad}, timeout=15)
            if code != 200 or not isinstance(data, dict):
                return al, [], f"http_{code}"
            raw_names = data.get("names") or []
        else:
            raw_names = (res.get("data") or {}).get("names") or []
        names = [n if isinstance(n, str) else str((n or {}).get("name") or "") for n in raw_names]
        return al, [n for n in names if n], None

    with ThreadPoolExecutor(max_workers=min(5, max(1, len(targets)))) as ex:
        results = list(ex.map(_query_owner, targets))

    roots: List[Tuple[str, str]] = []
    subs_by_parent: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    errors: List[str] = []
    for al, names, err in results:
        if err:
            errors.append(f"{al}:{err}")
        for nm in names:
            if "." in nm:
                lab, _, par = nm.partition(".")
                subs_by_parent[par].append((lab, al))
            else:
                roots.append((nm, al))

    group = str(getattr(args, "group", "all") or "all")
    total_subs = sum(len(v) for v in subs_by_parent.values())
    holding_wallets = sorted({al for al, names, _ in results if names})
    lines = [f"💼 Domain Holdings ({len(roots)} roots · {total_subs} subs · {len(holding_wallets)} wallets)"]
    if group in ("all", "roots") and roots:
        sample_r = ", ".join(nm for nm, _ in sorted(roots)[:16])
        more = f" +{len(roots) - 16}" if len(roots) > 16 else ""
        lines.append(f"• Roots ({len(roots)}): {sample_r}{more}")
    if group in ("all", "subs") and subs_by_parent:
        for par in sorted(subs_by_parent)[:10]:
            items_s = ", ".join(f"{lab}@{al}" for lab, al in sorted(subs_by_parent[par])[:8])
            more_s = f" +{len(subs_by_parent[par]) - 8}" if len(subs_by_parent[par]) > 8 else ""
            lines.append(f"• *.{par} ({len(subs_by_parent[par])}): {items_s}{more_s}")
    if errors:
        lines.append(f"• Unavailable wallets: {len(errors)}")
    card = "\n".join(lines)
    if getattr(args, "card", False):
        print(card)
        return 0
    print(json.dumps({
        "ok": True,
        "roots_count": len(roots),
        "subs_count": total_subs,
        "holding_wallets": holding_wallets,
        "roots": [{"name": nm, "wallet": al} for nm, al in sorted(roots)],
        "subs": {par: [{"label": lab, "wallet": al} for lab, al in sorted(vs)] for par, vs in sorted(subs_by_parent.items())},
        "errors": errors,
        "telegram_card": card,
    }, indent=2))
    return 0


def cmd_profile_set(args: argparse.Namespace) -> int:
    """Wrap `build_profile_witness` + `title setMetadata` cleanly (replaces profile_set.py)."""
    import subprocess
    from poa_confirm import should_auto_notify_dry_run

    name = str(args.name).strip().lower()
    alias, wallet = load_wallet(args.wallet)
    desc = Path(args.description_file).read_text(encoding="utf-8").rstrip("\n")
    res = mcp_call("resolve_domain", {"name": name})
    if not res.get("ok"):
        raise RuntimeError(f"Could not resolve {name}: {res}")
    data = res.get("data") or {}
    rec = data.get("domain") or data
    owner = rec.get("owner")
    deed = rec.get("deedId") or rec.get("id")
    ver = int(rec.get("version") or 0)
    if owner != wallet["address"]:
        raise ValueError(f"Wallet {alias} does not own {name} (owner={owner})")
    wit = mcp_call("build_profile_witness", {
        "name": name,
        "poa": owner,
        "btc": getattr(args, "btc", None),
        "eth": getattr(args, "eth", None),
        "description": desc,
        "image": getattr(args, "image", None),
    })
    if not wit.get("ok"):
        raise RuntimeError(f"build_profile_witness failed: {wit}")
    params = {"name": name, "expectedDeedId": deed, "expectedVersion": ver, "metadata": wit["data"]}
    cli_path = REPO_ROOT / "bin" / "poa_domains_cli.py"
    cmd = [sys.executable, str(cli_path), "title", "--wallet", alias, "--action", "setMetadata", "--params-json", json.dumps(params)]
    if args.confirm:
        cmd.extend(["--confirm", str(args.confirm)])
    else:
        cmd.append("--dry-run")
    if args.notify or (not args.confirm and should_auto_notify_dry_run()):
        cmd.append("--notify")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return int(proc.returncode or 0)


def cmd_ladder(args: argparse.Namespace) -> int:
    """
    Config-driven multi-account rotating auction ladder (replaces `domain_ladder.py`).
    One opener + rotating outbidders at +step every interval, stopping per lot when
    price >= base * max_mult or all accounts have bid. Silent when idle, auto-pauses
    on poadomains.link hold, button-gated (zero `--no-stage` bypass!).
    """
    accounts = [a.strip() for a in str(args.accounts).split(",") if a.strip()]
    if len(accounts) < 2:
        raise ValueError("ladder requires at least 2 comma-separated --accounts (opener + outbidder)")
    base_m = parse_poa_to_micros(str(args.base), allow_zero=False)
    cap_m = parse_poa_to_micros(str(args.max_poa), allow_zero=False)
    step = float(args.step)
    max_mult = float(args.max_mult)
    interval_s = max(60, int(args.interval_min) * 60)
    max_lot_m = int(round(base_m * max_mult))

    if getattr(args, "names_file", None):
        raw_names = json.loads(Path(args.names_file).read_text(encoding="utf-8"))
        names = [str(n.get("name") if isinstance(n, dict) else n).strip().lower() for n in raw_names if n]
    elif getattr(args, "names", None):
        names = [n.strip().lower() for n in str(args.names).split(",") if n.strip()]
    else:
        raise ValueError("Provide --names or --names-file for ladder lots")
    if not names:
        raise ValueError("No domain names supplied for ladder")

    worst_lot_total = 0
    cur_m = base_m
    for _ in accounts:
        if cur_m > max_lot_m:
            break
        worst_lot_total += cur_m
        cur_m = int(round(cur_m * step))
    est_total_m = worst_lot_total * len(names)
    if est_total_m > cap_m:
        raise ValueError(
            f"LADDER_CAP_EXCEEDED: Estimated worst-case {format_poa_human(format_micros_to_poa(est_total_m))} POA > --max-poa {format_poa_human(format_micros_to_poa(cap_m))}"
        )

    state_path = Path(args.state_file) if getattr(args, "state_file", None) else (_batches_dir() / "ladder_state.json")
    binding = canonical_binding(
        op="market_ladder",
        wallet_alias="multi",
        actor=load_wallet(accounts[0])[1]["address"],
        target=f"{len(names)}_ladder_lots",
        amount_micros=est_total_m,
        params={
            "names": sorted(names),
            "accounts": accounts,
            "base": format_micros_to_poa(base_m),
            "step": f"{step:.4f}",
            "max_mult": f"{max_mult:.4f}",
            "interval_s": interval_s,
            "max_poa": format_micros_to_poa(cap_m),
        },
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, ttl_s=900, summary=f"Auction ladder: {len(names)} lots across {len(accounts)} wallets (cap {format_poa_human(format_micros_to_poa(cap_m))} POA)")
        argv = [
            "ladder",
            "--accounts", ",".join(accounts),
            "--base", str(args.base),
            "--step", f"{step:.4f}",
            "--max-mult", f"{max_mult:.4f}",
            "--interval-min", str(args.interval_min),
            "--max-poa", str(args.max_poa),
            "--state-file", str(state_path),
        ]
        if getattr(args, "names_file", None):
            argv.extend(["--names-file", str(Path(args.names_file).resolve())])
        else:
            argv.extend(["--names", ",".join(names)])
        if getattr(args, "run_once", False):
            argv.append("--run-once")
        staged_ok = stage_pending_action(
            token=tok["confirm_token"],
            script=SCRIPT_NAME,
            argv=argv,
            summary=f"Auction ladder ({len(names)} lots, {len(accounts)} wallets, cap {format_poa_human(format_micros_to_poa(cap_m))} POA)",
            kind="batch",
            op="market_ladder",
            wallet_alias="multi",
            target=f"{len(names)}_ladder_lots",
            amount_poa=format_poa_human(format_micros_to_poa(cap_m)),
            expires_at=int(tok["expires_at"]),
            background=True,
        ) is not None
        from poa_confirm import should_auto_notify_dry_run

        out = {
            "ok": True,
            "dry_run": True,
            "lots": len(names),
            "accounts": accounts,
            "base_poa": format_micros_to_poa(base_m),
            "step": step,
            "max_lot_poa": format_micros_to_poa(max_lot_m),
            "estimated_total_poa": format_micros_to_poa(est_total_m),
            "max_cap_poa": format_micros_to_poa(cap_m),
            "state_file": str(state_path),
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify or (staged_ok and should_auto_notify_dry_run()):
            send_preset(
                "confirm-batch",
                text=(
                    f"🪜 Confirm Auction Ladder ({len(names)} lots)\n"
                    f"• Accounts: {', '.join(accounts)}\n"
                    f"• Base {format_poa_human(format_micros_to_poa(base_m))} POA · +{int((step-1)*100)}% every {args.interval_min}m (stop {max_mult}x)\n"
                    f"• Cap: {format_poa_human(format_micros_to_poa(cap_m))} POA · expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    ec = fetch_escrow_capabilities()
    if ec.get("held"):
        if args.notify:
            send_preset("job-paused", text=f"⏸ Auction ladder paused — poadomains.link is temporarily held.")
        print(json.dumps({"ok": True, "paused": True, "reason": "ESCROW_HELD", "placed": 0}, indent=2))
        return 0

    st = read_json(state_path, default={"lots": {}, "last_tick_at": 0}) or {"lots": {}, "last_tick_at": 0}
    now_s = int(time.time())
    if getattr(args, "run_once", False) and (now_s - int(st.get("last_tick_at") or 0)) < (interval_s - 30):
        # Silent no-op for systemd timers inside cooldown window
        return 0

    placed = 0
    skipped = 0
    from poa_domains_cli import rest_request

    for nm in names:
        lot_st = st.setdefault("lots", {}).setdefault(nm, {"step_idx": 0, "done": False, "last_bid_poa": "0"})
        if lot_st.get("done"):
            continue
        idx = int(lot_st.get("step_idx") or 0)
        if idx >= len(accounts):
            lot_st["done"] = True
            continue
        wal = accounts[idx]
        target_m = int(round(base_m * (step ** idx)))
        if target_m > max_lot_m:
            lot_st["done"] = True
            continue
        # Resolve open/queued auction id for nm
        auc_id = str(lot_st.get("auction_id") or "")
        if not auc_id:
            for ph in ("live", "queued"):
                c_m, body_m = rest_request("GET", "/v1/escrow/market", query={"phase": ph, "name": nm, "limit": "5"})
                if c_m == 200 and isinstance(body_m, dict):
                    for it in body_m.get("items") or []:
                        if isinstance(it, dict) and str(it.get("name") or "").lower() == nm and str(it.get("kind") or "") == "auction":
                            auc_id = str(it.get("id") or "")
                            lot_st["auction_id"] = auc_id
                            break
                if auc_id:
                    break
        if not auc_id:
            skipped += 1
            continue
        _, wdoc = load_wallet(wal)
        avail_m = fetch_escrow_available_micros(wdoc, ec)
        if avail_m < target_m:
            skipped += 1
            continue
        rc, resp, eid, ec = poa_batch._submit_escrow_with_retry(
            wdoc,
            ec,
            "bid",
            {"auction": auc_id, "amount": format_micros_to_poa(target_m)},
            timeout=ESCROW_POST_TIMEOUT_S,
            wait_hold_s=int(args.wait_hold or 120),
            notify=False,
        )
        if 200 <= rc < 300:
            placed += 1
            lot_st["step_idx"] = idx + 1
            lot_st["last_bid_poa"] = format_micros_to_poa(target_m)
            lot_st["last_wallet"] = wal
            lot_st["last_entry_id"] = eid
            if idx + 1 >= len(accounts):
                lot_st["done"] = True
        else:
            skipped += 1

    st["last_tick_at"] = now_s
    atomic_write_json(state_path, st)
    all_done = all(bool((st.get("lots") or {}).get(nm, {}).get("done")) for nm in names)
    out = {"ok": True, "placed": placed, "skipped": skipped, "lots": len(names), "all_done": all_done, "state_file": str(state_path)}
    print(json.dumps(out, indent=2))
    if args.notify and (placed > 0 or all_done):
        notify_process_completed("Auction Ladder", summary=f"{placed} bid(s) placed · {skipped} skipped" + (" · complete!" if all_done else ""), preset="reconcile-orders")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    snap = poa_jobs.collect_live_snapshot()
    print(poa_jobs.format_jobs_card(snap))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Unified Zero-LLM Bulk Sell, Reprice, Auction, Ladder & Market Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Compact live status + ETA card")

    p_md = sub.add_parser("market-dump", help="Paginated MCP list_poa_auctions dump (bypasses REST 50-row cap)")
    p_md.add_argument("--phase", default="live", choices=["live", "queued", "closed", "all"])
    p_md.add_argument("--kind", default="all", choices=["all", "auction", "fixed"])
    p_md.add_argument("--name", default=None)
    p_md.add_argument("--sort", default="closes", choices=["closes", "price", "created"])
    p_md.add_argument("--order", default="asc", choices=["asc", "desc"])
    p_md.add_argument("--limit", type=int, default=0)
    p_md.add_argument("--wallet-owned", action="store_true")
    p_md.add_argument("--out", default=None)
    p_md.add_argument("--card", action="store_true")

    p_inv = sub.add_parser("inventory", help="Owned domains merged with live market status")
    p_inv.add_argument("--wallet", default=None)
    p_inv.add_argument("--all", action="store_true")
    p_inv.add_argument("--out", default=None)
    p_inv.add_argument("--card", action="store_true")

    p_bw = sub.add_parser("bid-wave", help="Build round-robin bids.json (never bids own listing)")
    p_bw.add_argument("--plan-file", required=True)
    p_bw.add_argument("--amount", required=True)
    p_bw.add_argument("--wallets", required=True)
    p_bw.add_argument("--out", required=True)

    def _add_mut_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--state-file", default=None)
        p.add_argument("--wait-hold", type=int, default=900)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--confirm", default=None)
        p.add_argument("--notify", action="store_true")

    p_lm = sub.add_parser("list-many", help="Bulk fixed-price domain/coupon listings (50 POA *.coupon / 100 POA std)")
    p_lm.add_argument("--items-file", required=True)
    p_lm.add_argument("--default-price", default=None)
    _add_mut_flags(p_lm)

    p_om = sub.add_parser("open-many", help="Bulk open POA auctions with reserve prices")
    p_om.add_argument("--items-file", required=True)
    p_om.add_argument("--default-reserve", default=None)
    _add_mut_flags(p_om)

    p_rm = sub.add_parser("reprice-many", help="Bulk 1-step cancel + relist price change")
    p_rm.add_argument("--items-file", required=True)
    p_rm.add_argument("--default-price", default=None)
    p_rm.add_argument("--kind", default="fixed", choices=["fixed", "sub"])
    _add_mut_flags(p_rm)

    p_cm = sub.add_parser("cancel-many", help="Bulk cancel open listings/auctions/subname listings")
    p_cm.add_argument("--items-file", required=True)
    p_cm.add_argument("--kind", default="fixed", choices=["fixed", "auction", "sub", "all"])
    _add_mut_flags(p_cm)

    p_lsm = sub.add_parser("list-sub-many", help="Bulk root-domain subname monetization listings (>= 100 POA)")
    p_lsm.add_argument("--items-file", required=True)
    p_lsm.add_argument("--default-price", default=None)
    _add_mut_flags(p_lsm)

    p_rl = sub.add_parser("reladder", help="Resumable re-list settled + escalate open auctions + wave-close wait")
    p_rl.add_argument("--names-file", required=True)
    p_rl.add_argument("--cap", required=True)
    p_rl.add_argument("--max-poa", required=True)
    p_rl.add_argument("--rounds", type=int, default=12)
    p_rl.add_argument("--step", type=float, default=1.20)
    p_rl.add_argument("--big-step", type=float, default=1.50)
    p_rl.add_argument("--wait-min", type=int, default=10)
    _add_mut_flags(p_rl)

    p_bwt = sub.add_parser("bidwatch", help="Config-driven rotating bidder watch up to hard cap per auction")
    p_bwt.add_argument("--plan-file", required=True)
    p_bwt.add_argument("--cap", required=True)
    p_bwt.add_argument("--max-poa", required=True)
    _add_mut_flags(p_bwt)

    p_er = sub.add_parser("escrow-report", help="Parallel escrow balance report across wallets")
    p_er.add_argument("--wallets", default=None, help="Comma-separated aliases (default: all)")
    p_er.add_argument("--all", action="store_true", help="Include all local vaulted wallets")
    p_er.add_argument("--include-poaswap", action="store_true")
    p_er.add_argument("--card", action="store_true")

    p_hs = sub.add_parser("holdings-summary", help="Group owned root domains & subdomains by parent wallet")
    p_hs.add_argument("--wallets", default=None)
    p_hs.add_argument("--all", action="store_true", help="Include all local vaulted wallets")
    p_hs.add_argument("--include-poaswap", action="store_true")
    p_hs.add_argument("--group", default="all", choices=["all", "roots", "subs"])
    p_hs.add_argument("--card", action="store_true")

    p_ps = sub.add_parser("profile-set", help="Build MDX profile witness and stage setMetadata (button-gated)")
    p_ps.add_argument("--name", required=True)
    p_ps.add_argument("--wallet", required=True)
    p_ps.add_argument("--description-file", required=True)
    p_ps.add_argument("--btc", default=None)
    p_ps.add_argument("--eth", default=None)
    p_ps.add_argument("--image", default=None)
    p_ps.add_argument("--dry-run", action="store_true")
    p_ps.add_argument("--confirm", default=None)
    p_ps.add_argument("--notify", action="store_true")

    p_ld = sub.add_parser("ladder", help="Multi-account rotating auction ladder (replaces domain_ladder.py)")
    p_ld.add_argument("--names", default=None, help="Comma-separated domain names")
    p_ld.add_argument("--names-file", default=None)
    p_ld.add_argument("--accounts", required=True, help="Comma-separated aliases (opener first)")
    p_ld.add_argument("--base", default="100")
    p_ld.add_argument("--step", type=float, default=1.20)
    p_ld.add_argument("--max-mult", type=float, default=2.0)
    p_ld.add_argument("--interval-min", type=int, default=20)
    p_ld.add_argument("--max-poa", required=True)
    p_ld.add_argument("--run-once", action="store_true")
    _add_mut_flags(p_ld)

    args = parser.parse_args()
    try:
        dispatch = {
            "status": cmd_status,
            "market-dump": cmd_market_dump,
            "inventory": cmd_inventory,
            "bid-wave": cmd_bid_wave,
            "list-many": lambda a: _cmd_bulk_list_or_open(a, action="list"),
            "open-many": lambda a: _cmd_bulk_list_or_open(a, action="open"),
            "reprice-many": cmd_reprice_many,
            "cancel-many": cmd_cancel_many,
            "list-sub-many": cmd_list_sub_many,
            "reladder": cmd_reladder,
            "bidwatch": cmd_bidwatch,
            "escrow-report": cmd_escrow_report,
            "holdings-summary": cmd_holdings_summary,
            "profile-set": cmd_profile_set,
            "ladder": cmd_ladder,
        }
        return int(dispatch[args.cmd](args))
    except EscrowProtocolDriftError as e:
        print(json.dumps({"ok": False, "code": e.code, "retryable_by_wait": False, "error": redact_secrets(str(e)), "pin_drift": e.drift}, indent=2))
        return 2
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
