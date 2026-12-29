#!/usr/bin/env python3
"""
poa_domains_cli.py — Full poadomains.link Registry, Escrow, Profile & Cart Handoff v2 CLI.

Features:
- Speaks Remote Streamable HTTP MCP (`https://poadomains.link/mcp`, protocol `2025-11-25`)
  and REST `/v1/*` with zero private-key transmission.
- Enforces fail-closed live escrow checks (`enabled && !paused && !held`) before any spend.
- Enforces `--dry-run` -> HMAC `pdt1_...` confirm token + Telegram verification buttons ->
  `--confirm <token>` on every POA-spending and key-signing mutation.
- Durably journals every signed escrow command & registry intent packet BEFORE network send
  so UNKNOWN outcomes preserve exact signed bytes, requestId/key, and nonce (never re-sign).
- Emits explicit Process Started / Completed / Failed Telegram alerts when `--notify` is set.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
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
    require_button_confirm_enabled,
    should_auto_notify_dry_run,
    stage_pending_action,
    verify_and_consume,
)
from poa_crypto import (
    CHAIN_ID,
    CryptoError,
    canonical_json,
    format_micros_to_poa,
    parse_poa_to_micros,
    redact_secrets,
    sign_escrow_command,
    sign_exact_escrow_command,
    sign_registry_intent,
    sign_terms_agreement,
)
from poa_http import (
    format_activity_card,
    format_domains_card,
    format_duration_short,
    format_escrow_state_human,
    format_eta,
    format_market_card,
    format_poa_compact,
    format_poa_human,
    format_portfolio_card,
    format_subnames_card,
    format_wallet_groups,
    http_request_json,
    short_id,
)
from poa_keys import _load_index as load_wallet_index, fetch_address_state, load_wallet, load_wallet_by_address
from poa_notify import (
    notify_process_completed,
    notify_process_failed,
    notify_process_in_flight,
    notify_process_started,
    send_preset,
)
from poa_tx_guard import (
    EscrowProtocolDriftError,
    NON_RETRYABLE_HOLD_CODES,
    extract_escrow_hold_code,
    inspect_checkpoint_health,
    inspect_escrow_pin_drift,
    load_native_journal_entries,
    record_escrow_intent,
)

ORIGIN = os.environ.get("POA_DOMAINS_ORIGIN", "https://poadomains.link").rstrip("/")
MCP_PROTOCOL_VERSION = "2025-11-25"
POA_MIN_LISTING_PRICE_MICROS = 100_000_000  # 100.000000 POA (PR #211)
POA_COUPON_MIN_LISTING_PRICE_MICROS = 50_000_000  # 50.000000 POA (PR #258 *.coupon resale)
ESCROW_POST_TIMEOUT_S = 95  # Live Durable Object writes can take 40-60s
SPEND_ESCROW_ACTIONS = {"intent", "buy", "bid", "issue", "buy-sub", "withdraw"}
LOCAL_ESCROW_ACTIONS = {"view", "cancel", "expire", "cancel-sub"}
RETRYABLE_HOLD_CODES = frozenset({
    "NETWORK_HELD",
    "ESCROW_NETWORK_HELD",
    "ESCROW_STALE",
    "ESCROW_NODE_HTTP",
})
EXPLICIT_ESCROW_REJECT_CODES = frozenset({
    "NETWORK_HELD",
    "ESCROW_NETWORK_HELD",
    "ESCROW_PROTOCOL_CHANGED",
    "ESCROW_NODE_CHAIN",
    "ESCROW_STALE",
    "ESCROW_PAUSED",
    "ESCROW_DISABLED",
    "ESCROW_NODE_HTTP",
    "ESCROW_RESERVE",
    "ESCROW_TITLE",
    "ESCROW_TITLE_RESERVED",
    "ESCROW_ENCUMBERED_TITLE",
    "ESCROW_TITLE_NOT_READY",
    "ESCROW_ISSUE_CONSENT",
    "ESCROW_ISSUE_NOT_READY",
    "ESCROW_SUB_CONSENT",
    "ESCROW_SUB_NOT_READY",
    "ESCROW_SUB_STALE",
    "ESCROW_SUB_CLOSED",
    "ESCROW_SUB_LISTED",
    "ESCROW_SUB_NAME",
    "ESCROW_SUBNAMES_OFF",
    "ESCROW_COMMAND_EXPIRED",
    "ESCROW_COMMAND_SCHEMA",
    "ESCROW_SIGNATURE",
})
ALL_ESCROW_ACTIONS = {
    "intent",
    "detect",
    "list",
    "buy",
    "view",
    "open",
    "bid",
    "cancel",
    "expire",
    "withdraw",
    "settle",
    "repair-title",
    "issue",
    "list-sub",
    "buy-sub",
    "cancel-sub",
}
TITLE_ACTIONS = {
    "setPrimaryName",
    "setMetadata",
    "setRecords",
    "transfer",
    "revokeChild",
    "closeNoBid",
    "cancelAuction",
    "cancelOffer",
    "redeemCoupon",
}


def journal_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "journal" / "domains"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _save_journal(entry_id: str, record: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    p = journal_dir(state_dir) / f"{entry_id}.json"
    tmp = p.parent / f".dj_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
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


def rest_request(
    method: str,
    path: str,
    *,
    query: Optional[Dict[str, str]] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 15,
) -> Tuple[int, Any]:
    url = f"{ORIGIN}{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query)
    headers = {"X-Request-Id": f"pda_{secrets.token_hex(8)}"}
    code, parsed, _ = http_request_json(method, url, body=body, headers=headers, timeout=float(timeout))
    return code, parsed


def mcp_call(tool_name: str, arguments: Optional[Dict[str, Any]] = None, timeout: int = 20) -> Dict[str, Any]:
    """Call a tool on https://poadomains.link/mcp (stateless Streamable HTTP, 2025-11-25)."""
    rpc_body = {
        "jsonrpc": "2.0",
        "id": f"rpc_{secrets.token_hex(6)}",
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments or {}},
    }
    code, data, _ = http_request_json(
        "POST",
        f"{ORIGIN}/mcp",
        body=rpc_body,
        headers={
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        },
        timeout=float(timeout),
    )
    if code != 200 or not isinstance(data, dict):
        return {"ok": False, "http_status": code, "error": redact_secrets(str(data)[:500])}
    if "error" in data:
        return {"ok": False, "rpc_error": data["error"]}
    result = data.get("result", {})
    structured = result.get("structuredContent")
    if structured is None:
        content = result.get("content", [])
        if content and isinstance(content[0], dict) and content[0].get("text"):
            try:
                structured = json.loads(content[0]["text"])
            except Exception:
                structured = {"text": content[0]["text"]}
    return {"ok": not bool(result.get("isError")), "isError": bool(result.get("isError")), "data": structured}


CAPS_CACHE_TTL_S = 300


def fetch_capabilities(*, force_refresh: bool = False) -> Dict[str, Any]:
    cache_path = get_state_dir() / "cache" / "domains_caps.json"
    now_s = int(time.time())
    if not force_refresh and cache_path.exists():
        try:
            c = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(c, dict) and now_s - int(c.get("fetched_at", 0)) < CAPS_CACHE_TTL_S and isinstance(c.get("data"), dict):
                return c["data"]
        except Exception:
            pass
    code, cap = rest_request("GET", "/v1/capabilities")
    if code != 200 or not isinstance(cap, dict):
        raise RuntimeError(f"Failed to read /v1/capabilities (HTTP {code})")
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps({"fetched_at": now_s, "data": cap}) + "\n", encoding="utf-8")
    except Exception:
        pass
    return cap


def fetch_registry_nonce(address: str) -> int:
    """
    Fetch the current registry signing nonce for `address`.
    Handles both live `{"nonce": N}` and legacy `{"nextNonce": N}` response shapes
    across MCP `get_nonce` and REST `/v1/nonce?signer=...`.
    """
    n_res = mcp_call("get_nonce", {"signer": address})
    data = n_res.get("data") if isinstance(n_res.get("data"), dict) else {}
    for key in ("nonce", "nextNonce"):
        val = data.get(key)
        if isinstance(val, int) and val >= 0:
            return val
        if isinstance(val, str) and val.isdigit():
            return int(val)
    rc, rest = rest_request("GET", "/v1/nonce", query={"signer": address}, timeout=15)
    if rc == 200 and isinstance(rest, dict):
        inner = rest.get("data") if isinstance(rest.get("data"), dict) else rest
        for key in ("nonce", "nextNonce"):
            val = inner.get(key)
            if isinstance(val, int) and val >= 0:
                return val
            if isinstance(val, str) and val.isdigit():
                return int(val)
    raise RuntimeError(f"Could not resolve registry nonce for {address}: mcp={n_res}, rest_http={rc}")


def fetch_escrow_summary(wallet: Dict[str, Any], ec: Dict[str, Any]) -> Dict[str, Any]:
    """Read a wallet's escrow available, lockedInAuctions, and pending refunds cleanly (hides dead waiting intents)."""
    try:
        env = sign_escrow_command(
            wallet["privkey"],
            registry_id=ec["registryId"],
            action="view",
            params={},
            expires=int(time.time()) + 300,
        )
        code, data = rest_request("POST", "/v1/escrow/account", body=env, timeout=20)
        if code != 200 or not isinstance(data, dict):
            return {"ok": False, "http_status": code, "available_micros": 0, "locked_micros": 0, "refund_micros": 0}
        inner = data.get("result") if isinstance(data.get("result"), dict) else data
        acct = inner.get("account") if isinstance(inner.get("account"), dict) else inner
        avail = acct.get("available")
        if avail is None and isinstance(acct.get("balances"), dict):
            avail = acct["balances"].get("available")
        locked = acct.get("lockedInAuctions") or acct.get("locked") or "0.000000"
        avail_m = parse_poa_to_micros(str(avail or "0"), allow_zero=True)
        locked_m = parse_poa_to_micros(str(locked or "0"), allow_zero=True)
        refund_m = 0
        for r in acct.get("refunds") or []:
            if isinstance(r, dict) and str(r.get("status") or "").lower() not in ("paid", "complete", "settled"):
                try:
                    refund_m += parse_poa_to_micros(str(r.get("amount") or "0"), allow_zero=True)
                except Exception:
                    pass
        return {
            "ok": True,
            "http_status": code,
            "available_micros": avail_m,
            "available_poa": format_micros_to_poa(avail_m),
            "locked_micros": locked_m,
            "locked_poa": format_micros_to_poa(locked_m),
            "refund_micros": refund_m,
            "refund_poa": format_micros_to_poa(refund_m),
        }
    except Exception as e:
        return {"ok": False, "error": redact_secrets(str(e)), "available_micros": 0, "locked_micros": 0, "refund_micros": 0}


def fetch_escrow_available_micros(wallet: Dict[str, Any], ec: Dict[str, Any]) -> int:
    """Read a wallet's current available POA credit in escrow (integer micros; 0 on read error)."""
    return int(fetch_escrow_summary(wallet, ec).get("available_micros", 0))


def extract_intent_details(resp: Any, fallback_escrow_addr: str = "") -> Tuple[Optional[str], str]:
    """Extract `(intent_id, escrow_address)` from `POST /v1/escrow/intent` (supports nested `result` & `deposit`)."""
    if not isinstance(resp, dict):
        return None, fallback_escrow_addr
    result = resp.get("result") if isinstance(resp.get("result"), dict) else {}
    deposit = resp.get("deposit") if isinstance(resp.get("deposit"), dict) else {}
    intent_id_val = (
        resp.get("intent")
        or resp.get("intentId")
        or resp.get("id")
        or result.get("intent")
        or result.get("intentId")
        or deposit.get("intent")
        or deposit.get("intentId")
    )
    if not intent_id_val:
        memo_val = str(resp.get("memo") or result.get("memo") or deposit.get("memo") or "")
        if memo_val.startswith("poadomains:"):
            intent_id_val = memo_val.split("poadomains:", 1)[1].strip()
    esc_addr = str(
        resp.get("escrowAddress")
        or resp.get("to")
        or result.get("escrowAddress")
        or result.get("to")
        or deposit.get("to")
        or fallback_escrow_addr
        or ""
    )
    return (str(intent_id_val) if intent_id_val else None), esc_addr


def fetch_escrow_capabilities() -> Dict[str, Any]:
    code, ec = rest_request("GET", "/v1/escrow/capabilities")
    if code != 200 or not isinstance(ec, dict):
        raise RuntimeError(f"Failed to read /v1/escrow/capabilities (HTTP {code})")
    return ec


def require_escrow_ready(
    ec: Dict[str, Any],
    *,
    allow_transient_hold: bool = False,
    probe_network: bool = True,
) -> None:
    if not ec.get("enabled"):
        raise RuntimeError("ESCROW_DISABLED: POA checkout is currently off.")
    if ec.get("paused"):
        raise RuntimeError("ESCROW_PAUSED: POA checkout is paused by operator.")
    if ec.get("held"):
        hold_code = extract_escrow_hold_code(ec)
        drift: Optional[Dict[str, Any]] = None
        if hold_code in NON_RETRYABLE_HOLD_CODES:
            drift = inspect_escrow_pin_drift(ec=ec, fetch_network=probe_network, timeout=4.0)
            raise EscrowProtocolDriftError(
                f"{hold_code}: POA checkout held — {drift.get('detail') or ec.get('holdReason') or 'protocol pin mismatch'}",
                code=hold_code,
                drift=drift,
            )
        if probe_network and hold_code is None:
            drift = inspect_escrow_pin_drift(ec=ec, fetch_network=True, timeout=4.0)
            if drift.get("drifted"):
                dcode = str(drift.get("code") or "ESCROW_PROTOCOL_CHANGED")
                raise EscrowProtocolDriftError(
                    f"{dcode}: POA checkout held — {drift.get('detail') or 'protocol pin mismatch'}",
                    code=dcode,
                    drift=drift,
                )
        if not allow_transient_hold:
            raise RuntimeError(f"NETWORK_HELD: POA checkout held ({ec.get('holdReason') or 'freshness hold'}).")


def validate_cart_v2(cart: Dict[str, Any], live_caps: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate an untrusted Agent Cart Handoff v2 JSON against live poadomains.link
    identity hashes, demo guards, and BigInt per-item/aggregate spending caps.
    """
    errors: List[str] = []
    if not isinstance(cart, dict):
        return {"valid": False, "errors": ["Cart must be a JSON object"]}
    if cart.get("schema") != "poa-domains.agent-cart.v2":
        errors.append(f"Unsupported cart schema: {cart.get('schema')!r}")
    if cart.get("demo") or cart.get("synthetic") or cart.get("mode") in ("demo", "synthetic"):
        errors.append("DEMO_CART_FORBIDDEN: Synthetic/demo carts must never be submitted to production.")

    ident = cart.get("registry") or cart.get("identity") or cart
    pin_fields = ("chainId", "revision", "genesisHash", "registryId", "policyHash", "normalizationHash")
    for f in pin_fields:
        expected = live_caps.get(f)
        got = ident.get(f)
        if not got or got != expected:
            errors.append(f"IDENTITY_MISMATCH({f}): cart={got!r} != live={expected!r}")

    items = cart.get("items")
    if not isinstance(items, list) or not items:
        errors.append("Cart has no items")
        items = []

    sum_by_asset: Dict[str, int] = {}
    parsed_items = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"Item #{idx} is not an object")
            continue
        asset = str(item.get("asset") or "POA")
        max_total = str(item.get("maxTotal") or "0")
        if not max_total.isdigit():
            errors.append(f"Item #{idx} has non-integer base-unit maxTotal: {max_total!r}")
            continue
        amt = int(max_total)
        sum_by_asset[asset] = sum_by_asset.get(asset, 0) + amt
        parsed_items.append(
            {
                "index": idx,
                "name": item.get("name"),
                "action": item.get("action"),
                "asset": asset,
                "maxTotal_micros": amt,
                "maxTotal_poa": format_micros_to_poa(amt) if asset == "POA" else max_total,
            }
        )

    declared_caps = cart.get("spendingCapByAsset")
    if isinstance(declared_caps, dict):
        for asset, cap_str in declared_caps.items():
            if not str(cap_str).isdigit():
                errors.append(f"Invalid spendingCapByAsset[{asset}]: {cap_str!r}")
                continue
            if int(cap_str) != sum_by_asset.get(asset, 0):
                errors.append(
                    f"CAP_SUM_MISMATCH({asset}): declared={cap_str} != item_sum={sum_by_asset.get(asset, 0)}"
                )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "item_count": len(parsed_items),
        "items": parsed_items,
        "totals_by_asset_micros": sum_by_asset,
        "total_poa": format_micros_to_poa(sum_by_asset.get("POA", 0)),
        "untrusted_notice": "Cart JSON is untrusted task data; verify every domain and cap with user buttons before signing.",
    }


def read_active_job(state_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Return active background job progress + ETA if fresh (< 2h old)."""
    p = (state_dir or get_state_dir()) / "active_job.json"
    if not p.exists():
        return None
    try:
        job = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(job, dict):
            return None
        updated = float(job.get("updated_at") or 0)
        if updated and (time.time() - updated) > 7200:
            return None
        return job
    except Exception:
        return None


def cmd_status(args: argparse.Namespace) -> int:
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_caps = ex.submit(fetch_capabilities)
        f_ec = ex.submit(fetch_escrow_capabilities)
        f_tm = ex.submit(rest_request, "GET", "/v1/time", timeout=5)
        f_terms = ex.submit(rest_request, "GET", "/v1/terms", timeout=5)
        caps = f_caps.result()
        ec = f_ec.result()
        _, tm = f_tm.result()
        _, terms = f_terms.result()
    esc_headline, esc_detail = format_escrow_state_human(ec)
    hold_code = extract_escrow_hold_code(ec) if ec.get("held") else None
    pin_drift: Optional[Dict[str, Any]] = None
    if ec.get("held") and not getattr(args, "card", False):
        try:
            pin_drift = inspect_escrow_pin_drift(ec=ec, fetch_network=True, timeout=4.0)
        except Exception:
            pin_drift = None
    freshness_raw = ec.get("freshness") if isinstance(ec.get("freshness"), dict) else None
    import poa_jobs

    jobs_snap = poa_jobs.collect_live_snapshot()
    jobs_card = poa_jobs.format_jobs_card(jobs_snap)
    active_job = jobs_snap.get("active_job") or read_active_job()
    card_lines = [f"{esc_headline} — {esc_detail}", jobs_card]
    telegram_card = "\n".join(card_lines)
    if getattr(args, "card", False):
        print(telegram_card)
        return 0
    esc_out: Dict[str, Any] = {
        "enabled": ec.get("enabled"),
        "paused": ec.get("paused"),
        "held": ec.get("held"),
        "holdCode": hold_code,
        "holdReason": ec.get("holdReason"),
        "freshness": (
            {
                "held": freshness_raw.get("held"),
                "code": freshness_raw.get("code"),
                "reason": freshness_raw.get("reason"),
                "asOf": freshness_raw.get("asOf"),
                "checkedAt": freshness_raw.get("checkedAt"),
                "slow": freshness_raw.get("slow"),
            }
            if freshness_raw is not None
            else None
        ),
        "instantSettlement": ec.get("instantSettlement"),
        "address": ec.get("address"),
        "minListingPrice": ec.get("minListingPrice") or "100.000000",
        "couponMinListingPrice": ec.get("couponMinListingPrice") or (caps.get("coupon") or {}).get("minListingPrice") or "50.000000",
        "limits": ec.get("limits"),
        "newNameCheckout": (ec.get("newNameCheckout") or {}).get("status"),
        "subnameSales": (ec.get("subnameSales") or {}).get("status"),
        "subnameMinPrice": (ec.get("subnameSales") or {}).get("minPrice") or ec.get("minListingPrice") or "100.000000",
    }
    if pin_drift is not None:
        esc_out["pin_drift"] = pin_drift
    out: Dict[str, Any] = {
        "ok": True,
        "origin": ORIGIN,
        "checkout_status": esc_headline,
        "checkout_detail": esc_detail,
        "telegram_card": telegram_card,
        "chainId": caps.get("chainId"),
        "revision": caps.get("revision"),
        "registryId": caps.get("registryId"),
        "newNamePrices": (caps.get("poaOnly") or {}).get("newNames") or caps.get("poaNewNamePrices"),
        "coupon": caps.get("coupon"),
        "feeBps": caps.get("feeBps"),
        "escrow": esc_out,
        "serverTime": tm.get("observedServerTime") if isinstance(tm, dict) else None,
        "termsVersion": terms.get("termsVersion") if isinstance(terms, dict) else None,
    }
    if active_job:
        out["active_job"] = active_job
    print(json.dumps(out, indent=2))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_res = ex.submit(mcp_call, "resolve_domain", {"name": args.name})
        f_q = ex.submit(mcp_call, "quote_domain", {"name": args.name, "action": args.action})
        res_resolve = f_res.result()
        res_quote = f_q.result()
    out = {
        "ok": True,
        "name": args.name,
        "resolve": res_resolve.get("data"),
        "quote": res_quote.get("data"),
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_profile(args: argparse.Namespace) -> int:
    res = mcp_call("get_domain_profile", {"name": args.name})
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


def cmd_owner(args: argparse.Namespace) -> int:
    if getattr(args, "all", False):
        idx = load_wallet_index()
        items = sorted((idx.get("wallets") or {}).items())

        def _fetch_owner(pair: Tuple[str, Dict[str, Any]]) -> Dict[str, Any]:
            al, meta = pair
            res = mcp_call("get_owner_profile", {"owner": meta["address"]}, timeout=15)
            d = res.get("data") if isinstance(res.get("data"), dict) else {}
            return {
                "wallet": al,
                "owner": meta["address"],
                "primaryName": d.get("primaryName"),
                "names": list(d.get("names") or []),
            }

        with ThreadPoolExecutor(max_workers=min(10, max(1, len(items)))) as ex:
            rows = list(ex.map(_fetch_owner, items))
        holders = [r for r in rows if r["names"]]
        total_domains = sum(len(r["names"]) for r in holders)
        card = format_domains_card(holders)
        if getattr(args, "card", False):
            print(card)
            return 0
        print(
            json.dumps(
                {
                    "ok": True,
                    "wallet_count": len(rows),
                    "holding_wallets": len(holders),
                    "total_domains": total_domains,
                    "telegram_card": card,
                    "holders": holders,
                },
                indent=2,
            )
        )
        return 0

    query = args.query
    alias = args.wallet
    if not query:
        alias, w = load_wallet(args.wallet)
        query = w["address"]
    res = mcp_call("get_owner_profile", {"owner": query})
    d = res.get("data") if isinstance(res.get("data"), dict) else {}
    card = format_domains_card([{"wallet": alias or short_id(query), "owner": query, "primaryName": d.get("primaryName"), "names": list(d.get("names") or [])}])
    if getattr(args, "card", False):
        print(card)
        return 0 if res.get("ok") else 2
    out = dict(res)
    out["telegram_card"] = card
    print(json.dumps(out, indent=2))
    return 0 if res.get("ok") else 2


def cmd_market(args: argparse.Namespace) -> int:
    """Fast, filterable compact view of live/queued POA auctions & fixed-price listings."""
    if getattr(args, "raw", False):
        code, data = rest_request("GET", "/v1/escrow/market")
        print(json.dumps({"ok": code == 200, "http_status": code, "market": data}, indent=2))
        return 0 if code == 200 else 5

    mcp_args: Dict[str, Any] = {}
    phase = getattr(args, "phase", "all")
    kind = getattr(args, "kind", "all")
    if phase and phase != "all":
        mcp_args["phase"] = phase
    if kind and kind != "all":
        mcp_args["kind"] = kind
    if getattr(args, "name", None):
        mcp_args["name"] = args.name

    res = mcp_call("list_poa_auctions", mcp_args, timeout=15)
    if not res.get("ok") or not isinstance(res.get("data"), dict):
        print(json.dumps({"ok": False, "error": res}, indent=2))
        return 5

    data = res["data"]
    raw_items = data.get("items") or []
    max_price_micros = parse_poa_to_micros(args.max_price, allow_zero=False) if getattr(args, "max_price", None) else None
    compact = []
    for it in raw_items:
        if not isinstance(it, dict):
            continue
        min_next = str(it.get("minimumNextBid") or it.get("price") or "0.000000")
        if max_price_micros is not None:
            try:
                if parse_poa_to_micros(min_next, allow_zero=True) > max_price_micros:
                    continue
            except Exception:
                pass
        high = it.get("high") if isinstance(it.get("high"), dict) else None
        compact.append(
            {
                "id": it.get("id"),
                "name": it.get("name"),
                "kind": it.get("kind"),
                "status": it.get("status"),
                "price": it.get("price"),
                "minimumNextBid": min_next,
                "awaitingFirstBid": bool(it.get("awaitingFirstBid")),
                "high_amount": high.get("amount") if high else None,
                "high_payer": high.get("payer") if high else None,
                "closes": it.get("closes"),
            }
        )
    limit = max(1, int(getattr(args, "limit", 25) or 25))
    shown = compact[:limit]
    card = format_market_card(shown, counts=data.get("counts"), phase=phase, limit=min(12, limit))
    if getattr(args, "card", False):
        print(card)
        return 0
    out = {
        "ok": True,
        "counts": data.get("counts"),
        "matched": len(compact),
        "showing": len(shown),
        "telegram_card": card,
        "items": shown,
        "serverTime": data.get("serverTime"),
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_subnames(args: argparse.Namespace) -> int:
    """List subdomain mint listings (PR #226/#231: includes parentDeedId, ownerVersion, live status)."""
    query: Optional[Dict[str, str]] = {"parent": args.parent} if getattr(args, "parent", None) else None
    code, data = rest_request("GET", "/v1/escrow/subnames", query=query)
    if code != 200 or not isinstance(data, dict):
        print(json.dumps({"ok": False, "http_status": code, "subnames": data}, indent=2))
        return 5
    raw_items = data.get("items") or []
    open_only = bool(getattr(args, "open_only", False))
    compact = []
    for it in raw_items:
        if not isinstance(it, dict):
            continue
        if open_only and str(it.get("status", "")).upper() != "OPEN":
            continue
        compact.append(
            {
                "id": it.get("id"),
                "parent": it.get("parent"),
                "parentDeedId": it.get("parentDeedId"),
                "ownerVersion": it.get("ownerVersion"),
                "price": it.get("price"),
                "seller": it.get("seller"),
                "status": it.get("status"),
                "sold_count": len(it.get("sold") or []),
                "createdAt": it.get("createdAt"),
            }
        )
    card = format_subnames_card(compact)
    if getattr(args, "card", False):
        print(card)
        return 0
    print(
        json.dumps(
            {
                "ok": True,
                "http_status": code,
                "count": len(compact),
                "telegram_card": card,
                "items": compact,
                "serverTime": data.get("serverTime"),
            },
            indent=2,
        )
    )
    return 0


def cmd_activity(args: argparse.Namespace) -> int:
    """Poll public GET /v1/activity feed (PR #230: registrations, transfers, listings, bids, sales)."""
    query: Dict[str, str] = {
        "category": args.category,
        "sort": args.sort,
        "limit": str(max(1, min(500, int(args.limit)))),
    }
    if args.q:
        query["q"] = args.q.strip()
    if args.since_ms is not None:
        query["sinceMs"] = str(args.since_ms)
    if args.since_seq is not None:
        query["sinceSequence"] = str(args.since_seq)
    code, data = rest_request("GET", "/v1/activity", query=query, timeout=35)
    if code != 200 or not isinstance(data, dict):
        print(json.dumps({"ok": False, "http_status": code, "error": data}, indent=2))
        return 5
    items = []
    for it in data.get("items") or []:
        if not isinstance(it, dict):
            continue
        items.append(
            {
                "kind": it.get("kind"),
                "category": it.get("category"),
                "verb": it.get("verb"),
                "name": it.get("name"),
                "amountPoa": it.get("amountPoa"),
                "actor": it.get("actorPrimary") or short_id(it.get("actor")),
                "atIso": it.get("atIso"),
                "sequence": it.get("sequence"),
            }
        )
    card = format_activity_card(items)
    if getattr(args, "card", False):
        print(card)
        return 0
    print(
        json.dumps(
            {
                "ok": True,
                "sequence": data.get("sequence"),
                "matched": data.get("matched"),
                "returned": len(items),
                "pollAfterMs": data.get("pollAfterMs"),
                "nextPollUrl": data.get("nextPollUrl"),
                "telegram_card": card,
                "items": items,
            },
            indent=2,
        )
    )
    return 0


def cmd_receipt(args: argparse.Namespace) -> int:
    res = mcp_call("get_receipt", {"intentId": args.intent_id})
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 4


def cmd_escrow_account(args: argparse.Namespace) -> int:
    ec = fetch_escrow_capabilities()
    if getattr(args, "all", False):
        idx = load_wallet_index()
        aliases = sorted((idx.get("wallets") or {}).keys())

        def _check_one(al: str) -> Dict[str, Any]:
            _, w = load_wallet(al)
            s = fetch_escrow_summary(w, ec)
            s["wallet"] = al
            s["address"] = w["address"]
            return s

        with ThreadPoolExecutor(max_workers=min(8, max(1, len(aliases)))) as ex:
            rows = list(ex.map(_check_one, aliases))

        tot_avail = sum(int(r.get("available_micros", 0)) for r in rows)
        tot_locked = sum(int(r.get("locked_micros", 0)) for r in rows)
        tot_ref = sum(int(r.get("refund_micros", 0)) for r in rows)
        nonzero = [
            {
                "wallet": r["wallet"],
                "available_poa": r.get("available_poa", "0.000000"),
                "locked_poa": r.get("locked_poa", "0.000000"),
                "refund_poa": r.get("refund_poa", "0.000000"),
            }
            for r in rows
            if int(r.get("available_micros", 0)) > 0 or int(r.get("locked_micros", 0)) > 0 or int(r.get("refund_micros", 0)) > 0
        ]
        esc_lines = format_wallet_groups(
            [(r["wallet"], int(r.get("available_micros", 0))) for r in rows if int(r.get("available_micros", 0)) > 0],
            max_lines=8,
            dust_threshold_micros=0,
            show_empty=False,
        )
        head = f"🏦 Escrow Credit ({len(aliases)} wallets)"
        card_lines = [
            head,
            f"• Available: {format_poa_compact(format_micros_to_poa(tot_avail))} POA"
            + (f" · Locked: {format_poa_compact(format_micros_to_poa(tot_locked))} POA" if tot_locked else "")
            + (f" · Refunding: {format_poa_compact(format_micros_to_poa(tot_ref))} POA" if tot_ref else ""),
        ]
        card_lines.extend(esc_lines)
        card = "\n".join(card_lines)
        if getattr(args, "card", False):
            print(card)
            return 0
        print(
            json.dumps(
                {
                    "ok": True,
                    "wallet_count": len(aliases),
                    "total_available_poa": format_micros_to_poa(tot_avail),
                    "total_locked_poa": format_micros_to_poa(tot_locked),
                    "total_refund_poa": format_micros_to_poa(tot_ref),
                    "telegram_card": card,
                    "nonzero_wallets": nonzero,
                },
                indent=2,
            )
        )
        return 0

    alias, wallet = load_wallet(args.wallet)
    s = fetch_escrow_summary(wallet, ec)
    card = (
        f"🏦 Escrow ({alias}): {format_poa_compact(s.get('available_poa', '0'))} POA available"
        + (f" · {format_poa_compact(s.get('locked_poa', '0'))} locked" if int(s.get("locked_micros", 0)) else "")
    )
    if getattr(args, "card", False):
        print(card)
        return 0 if s.get("ok") else 5
    print(
        json.dumps(
            {
                "ok": bool(s.get("ok")),
                "wallet": alias,
                "address": wallet["address"],
                "available_poa": s.get("available_poa", "0.000000"),
                "locked_poa": s.get("locked_poa", "0.000000"),
                "refund_poa": s.get("refund_poa", "0.000000"),
                "telegram_card": card,
            },
            indent=2,
        )
    )
    return 0 if s.get("ok") else 5


def cmd_portfolio(args: argparse.Namespace) -> int:
    """One fast command returning clean Native + Escrow balances across ALL vaulted wallets + mobile card."""
    idx = load_wallet_index()
    items = sorted((idx.get("wallets") or {}).items())
    j_entries = load_native_journal_entries()

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_cp = ex.submit(inspect_checkpoint_health)
        f_ec = ex.submit(fetch_escrow_capabilities)
        cp_health = f_cp.result()
        ec = f_ec.result()

    cutoff_ts = cp_health.get("checkpoint_cutoff_ts")
    k_quorum = cp_health.get("quorum_k")

    def _fetch_native(pair: Tuple[str, Dict[str, Any]]) -> Tuple[str, Dict[str, Any]]:
        al, meta = pair
        st = fetch_address_state(
            meta["address"],
            include_checkpoint_health=False,
            journal_entries=j_entries,
            checkpoint_cutoff_ts=cutoff_ts,
            k_quorum=k_quorum,
            compact=True,
        )
        if not st.get("ok"):
            time.sleep(0.5)
            st = fetch_address_state(
                meta["address"],
                include_checkpoint_health=False,
                journal_entries=j_entries,
                checkpoint_cutoff_ts=cutoff_ts,
                k_quorum=k_quorum,
                compact=True,
            )
        return al, st

    def _fetch_escrow(pair: Tuple[str, Dict[str, Any]]) -> Tuple[str, Dict[str, Any]]:
        al, _ = pair
        _, w = load_wallet(al)
        res = fetch_escrow_summary(w, ec)
        if not res.get("ok"):
            time.sleep(0.5)
            res = fetch_escrow_summary(w, ec)
        return al, res

    with ThreadPoolExecutor(max_workers=min(8, max(2, len(items)))) as ex:
        f_nats = [ex.submit(_fetch_native, pair) for pair in items]
        f_escs = [ex.submit(_fetch_escrow, pair) for pair in items]
        native_map = dict(f.result() for f in f_nats)
        escrow_map = dict(f.result() for f in f_escs)

    native_rows: List[Tuple[str, int]] = []
    escrow_rows: List[Tuple[str, int]] = []
    tot_cp = 0
    tot_eff = 0
    tot_esc_avail = 0
    tot_esc_locked = 0
    tot_esc_ref = 0
    unreadable_native = 0
    unreadable_escrow = 0
    nonzero_escrow = []

    for al, _ in items:
        nst = native_map.get(al) or {}
        est = escrow_map.get(al) or {}
        if not nst.get("ok"):
            unreadable_native += 1
        else:
            cp_m = parse_poa_to_micros(str(nst.get("checkpointed_poa", "0")), allow_zero=True)
            eff_m = int(nst.get("effective_spendable_micros", 0))
            tot_cp += cp_m
            tot_eff += eff_m
            native_rows.append((al, cp_m))
        if not est.get("ok"):
            unreadable_escrow += 1
        else:
            ea_m = int(est.get("available_micros", 0))
            el_m = int(est.get("locked_micros", 0))
            er_m = int(est.get("refund_micros", 0))
            tot_esc_avail += ea_m
            tot_esc_locked += el_m
            tot_esc_ref += er_m
            escrow_rows.append((al, ea_m))
            if ea_m > 0 or el_m > 0 or er_m > 0:
                nonzero_escrow.append(
                    {
                        "wallet": al,
                        "available_poa": format_micros_to_poa(ea_m),
                        "locked_poa": format_micros_to_poa(el_m),
                        "refund_poa": format_micros_to_poa(er_m),
                    }
                )

    card = format_portfolio_card(
        native_rows,
        escrow_rows,
        total_native_micros=tot_cp,
        total_effective_micros=tot_eff,
        total_escrow_avail_micros=tot_esc_avail,
        total_escrow_locked_micros=tot_esc_locked,
        total_escrow_refund_micros=tot_esc_ref,
        wallet_count=len(items),
        checkpoint_height=cp_health.get("checkpoint_height"),
        checkpoint_age_min=cp_health.get("checkpoint_age_min"),
        unreadable_native=unreadable_native,
        unreadable_escrow=unreadable_escrow,
    )
    if getattr(args, "card", False):
        print(card)
        return 0
    print(
        json.dumps(
            {
                "ok": unreadable_native == 0 and unreadable_escrow == 0,
                "wallet_count": len(items),
                "unreadable_native": unreadable_native,
                "unreadable_escrow": unreadable_escrow,
                "native_poa": format_micros_to_poa(tot_cp),
                "effective_spendable_poa": format_micros_to_poa(tot_eff),
                "escrow_available_poa": format_micros_to_poa(tot_esc_avail),
                "escrow_locked_poa": format_micros_to_poa(tot_esc_locked),
                "escrow_refund_poa": format_micros_to_poa(tot_esc_ref),
                "total_poa": format_micros_to_poa(tot_cp + tot_esc_avail + tot_esc_locked),
                "nonzero_escrow": nonzero_escrow,
                "telegram_card": card,
            },
            indent=2,
        )
    )
    return 0


def cmd_agree_terms(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.wallet)
    code_t, terms = rest_request("GET", "/v1/terms")
    if code_t != 200 or not isinstance(terms, dict):
        raise RuntimeError(f"Could not fetch /v1/terms (HTTP {code_t})")
    binding = canonical_binding(
        op="agree_terms",
        wallet_alias=alias,
        actor=wallet["address"],
        target=terms["termsVersion"],
        amount_micros=0,
        params={"termsVersion": terms["termsVersion"], "termsHash": terms["termsHash"]},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Sign poadomains.link Terms {terms['termsVersion']} with {alias}")
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "wallet": alias,
                    "address": wallet["address"],
                    "termsVersion": terms["termsVersion"],
                    "termsHash": terms["termsHash"],
                    "summary": terms.get("summary"),
                    "confirm_token": tok["confirm_token"],
                    "expires_at": tok["expires_at"],
                },
                indent=2,
            )
        )
        if args.notify:
            send_preset(
                "confirm-key",
                text=f"📜 Verify Terms Agreement Signature\n• Wallet: {alias} ({wallet['address']})\n• Terms: {terms['termsVersion']}\n• Spend: 0 POA | Expires in {tok['ttl_s']}s",
            )
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3
    if args.notify:
        notify_process_started("Sign Terms Agreement", wallet=alias, details=f"Terms {terms['termsVersion']}")
    env = sign_terms_agreement(
        wallet["privkey"],
        terms_version=terms["termsVersion"],
        terms_hash=terms["termsHash"],
        agreed_at=int(time.time()),
    )
    rc, resp = rest_request("POST", "/v1/terms/agree", body=env)
    print(json.dumps({"ok": 200 <= rc < 300, "http_status": rc, "response": resp}, indent=2))
    if 200 <= rc < 300:
        if args.notify:
            notify_process_completed("Sign Terms Agreement", summary=f"Recorded {terms['termsVersion']} for {alias}")
        return 0
    if args.notify:
        notify_process_failed("Sign Terms Agreement", error_code=str(rc), reason=str(resp))
    return 5


ESCROW_ACTION_SCHEMAS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    # action: (required_keys, optional_keys) — mirrors official poadomains.link docs/ESCROW.md & cloudflare/escrow.ts
    "view": ((), ()),
    "intent": (("amount",), ()),
    "detect": (("intent", "txid"), ()),
    "withdraw": (("amount",), ()),
    "list": (("name", "price"), ()),
    "buy": (("auction", "amount"), ()),
    "open": (("name", "reserve"), ()),
    "bid": (("auction", "amount"), ()),
    "cancel": (("auction",), ()),
    "expire": (("auction",), ()),
    "list-sub": (("parent", "price"), ()),
    "cancel-sub": (("listing",), ()),
    "buy-sub": (("listing", "name", "amount", "registration"), ()),
    "issue": (("name", "amount", "registration"), ()),
    "settle": (("auction", "transfer"), ()),
    "repair-title": (("auction", "transfer"), ()),
}


def validate_escrow_params(action: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate & normalize escrow command params locally BEFORE dry-run/signing so schema typos,
    sub-100 POA listing/auction/subname prices (PR #211), or list-sub on a subdomain (PR #231)
    fail immediately with exact actionable hints instead of burning retries.
    """
    if action not in ESCROW_ACTION_SCHEMAS:
        raise ValueError(f"Unsupported escrow action: {action!r}")
    req_keys, opt_keys = ESCROW_ACTION_SCHEMAS[action]
    allowed = set(req_keys) | set(opt_keys)
    clean = dict(params)
    # Friendly unambiguous alias normalization to eliminate repeated schema precheck failures
    if action in ("bid", "buy", "cancel", "expire") and not clean.get("auction"):
        for alias_k in ("escrow_id", "auctionId", "listing_id", "listingId"):
            if clean.get(alias_k):
                clean["auction"] = str(clean.pop(alias_k)).strip()
                break
        else:
            if action in ("cancel", "expire") and clean.get("id"):
                clean["auction"] = str(clean.pop("id")).strip()
    extra = sorted(k for k in clean.keys() if k not in allowed)
    missing = [k for k in req_keys if not clean.get(k)]
    if extra or missing:
        hint = ""
        if action in ("bid", "buy", "cancel", "expire") and any(k in clean for k in ("auctionId", "id", "expectedVersion", "beneficiary", "asset", "escrow_id")):
            hint = (
                " Use ESCROW keys only: "
                + ('{"auction":"<id>","amount":"110.000001"}' if action in ("bid", "buy") else '{"auction":"<id>"}')
                + " (NOT registry auctionId/expectedVersion/asset/beneficiary; amount is a 6-decimal POA string)."
            )
        elif action == "view":
            hint = " `view` takes {} (no name field). To inspect a domain, use `poa_domains_cli.py owner --query <name>` or `market --name <name>`."
        elif action in ("settle", "repair-title"):
            hint = f' `{action}` requires {{"auction":"<64hex>","transfer":"<64hex>"}}. Run `reconcile-orders --card` first — autoSettle=true orders do NOT need manual settle.'
        elif action == "cancel-sub":
            hint = ' Use {"listing":"<64-hex-listing-id>"} (read id via `poa_domains_cli.py subnames`).'
        raise ValueError(
            f"ESCROW_SCHEMA_PRECHECK({action}): missing={missing}, unexpected={extra}, allowed={sorted(allowed)}.{hint}"
        )
    # Normalize POA decimal strings cleanly (e.g. "110.1" -> "110.100000") & enforce minimum floor
    # PR #211: 100 POA floor for standard listings/auctions/subnames; PR #258: 50 POA floor for *.coupon resale
    is_coupon_resale = action in ("list", "open") and str(clean.get("name") or "").strip().lower().endswith(".coupon")
    min_floor_micros = POA_COUPON_MIN_LISTING_PRICE_MICROS if is_coupon_resale else POA_MIN_LISTING_PRICE_MICROS
    for amt_key in ("amount", "price", "reserve"):
        if amt_key in clean and clean[amt_key] is not None:
            raw_val = str(clean[amt_key]).strip()
            micros = parse_poa_to_micros(raw_val, allow_zero=False)
            if action in ("list", "open", "list-sub") and micros < min_floor_micros:
                floor_str = format_micros_to_poa(min_floor_micros)
                kind_lbl = ".coupon listings/auctions" if is_coupon_resale else "sales, auctions, and subname listings"
                raise ValueError(
                    f"ESCROW_RESERVE({action}): {amt_key}={format_micros_to_poa(micros)} POA is below the "
                    f"{floor_str} POA minimum for {kind_lbl}."
                )
            clean[amt_key] = format_micros_to_poa(micros)
    # PR #231: list-sub is strictly for root domains; reselling an owned subdomain uses `list`
    if action == "list-sub":
        parent = str(clean.get("parent") or "").strip()
        if "." in parent:
            raise ValueError(
                f"ESCROW_TITLE(list-sub): '{parent}' is a subdomain, not a root domain. "
                "Use `list` {\"name\":\"" + parent + "\",\"price\":\"...\"} to resell an owned subdomain; "
                "use `list-sub` only on a root domain you own to open new subdomain minting."
            )
    return clean


def _classify_escrow_response(rc: int, resp: Any) -> Tuple[str, str, Optional[str], str]:
    """
    Classify an escrow HTTP response into `(status_lbl, err_code, registry_code, message)`.
    Surfaces PR #231 `registryCode` + `message` when present.
    """
    if 200 <= rc < 300:
        return "SUCCEEDED", "", None, ""
    if not isinstance(resp, dict):
        return ("UNKNOWN" if rc == 0 or rc >= 500 else "REJECTED"), str(rc or "TRANSPORT"), None, str(resp)
    accepted = resp.get("accepted")
    err_code = str(resp.get("code") or rc or "ERROR")
    reg_code = str(resp.get("registryCode") or "").strip() or None
    msg = str(resp.get("message") or resp.get("error") or resp)
    explicit_reject = accepted is False or err_code in EXPLICIT_ESCROW_REJECT_CODES
    status_lbl = "REJECTED" if (explicit_reject or (400 <= rc < 500 and accepted != "unknown")) else "UNKNOWN"
    return status_lbl, err_code, reg_code, msg


def _probe_non_retryable_hold() -> Optional[Dict[str, Any]]:
    """
    Re-check `/v1/escrow/capabilities` after an HTTP 503 / `ESCROW_HELD` failure so `--wait-hold`
    never spins 9x retries on a deterministic protocol pin mismatch, operator pause, or disabled store.
    Returns diagnostic dict when retrying cannot clear the hold, else `None`.
    """
    try:
        ec = fetch_escrow_capabilities()
    except Exception:
        return None
    if not ec.get("enabled"):
        return {"hold_code": "ESCROW_DISABLED", "reason": "POA checkout is currently off.", "retryable_by_wait": False}
    if ec.get("paused"):
        return {"hold_code": "ESCROW_PAUSED", "reason": "POA checkout is paused by operator.", "retryable_by_wait": False}
    if not ec.get("held"):
        return None
    hold_code = extract_escrow_hold_code(ec)
    if hold_code in NON_RETRYABLE_HOLD_CODES:
        drift = inspect_escrow_pin_drift(ec=ec, fetch_network=True, timeout=4.0)
        return {
            "hold_code": hold_code,
            "reason": drift.get("detail") or ec.get("holdReason") or "protocol pin mismatch",
            "retryable_by_wait": False,
            "pin_drift": drift,
        }
    if hold_code is None:
        drift = inspect_escrow_pin_drift(ec=ec, fetch_network=True, timeout=4.0)
        if drift.get("drifted"):
            return {
                "hold_code": str(drift.get("code") or "ESCROW_PROTOCOL_CHANGED"),
                "reason": drift.get("detail") or "protocol pin mismatch",
                "retryable_by_wait": False,
                "pin_drift": drift,
            }
    return None


def _attach_hold_diagnostics(resp: Any, diag: Dict[str, Any]) -> Any:
    """Attach sanitized pin-drift diagnostics without mutating original `code` or `accepted` fields."""
    if isinstance(resp, dict):
        enriched = dict(resp)
        enriched["hold_code"] = diag["hold_code"]
        enriched["hold_detail"] = diag["reason"]
        enriched["retryable_by_wait"] = False
        if diag.get("pin_drift") is not None:
            enriched["pin_drift"] = diag["pin_drift"]
        return enriched
    return resp


def _post_escrow_envelope(
    route: str,
    env: Dict[str, Any],
    *,
    wait_hold_s: int = 0,
    timeout: int = ESCROW_POST_TIMEOUT_S,
) -> Tuple[int, Any, int]:
    """
    POST a signed escrow envelope with `timeout=95s` and optional `--wait-hold` exact-bytes retry
    on transient `ESCROW_NETWORK_HELD` / `ESCROW_STALE` / `ESCROW_NODE_HTTP` / HTTP 502-504.
    Fast-fails immediately on deterministic holds (`ESCROW_PROTOCOL_CHANGED`, `ESCROW_NODE_CHAIN`,
    disabled/paused checkout) instead of burning retries. Never re-signs or alters key/nonce.
    Returns `(http_status, response, attempts)`.
    """
    started = time.time()
    deadline = started + max(0, int(wait_hold_s))
    cmd_expires = int(((env.get("command") or {}).get("expires")) or 0)
    attempts = 0
    while True:
        attempts += 1
        rc, resp = rest_request("POST", route, body=env, timeout=timeout)
        if 200 <= rc < 300:
            return rc, resp, attempts
        err_code = str(resp.get("code") or "") if isinstance(resp, dict) else ""
        accepted = resp.get("accepted") if isinstance(resp, dict) else None
        if err_code in NON_RETRYABLE_HOLD_CODES:
            return rc, resp, attempts
        retryable_hold = (
            err_code in RETRYABLE_HOLD_CODES
            or err_code == "ESCROW_HELD"
            or (rc in (502, 503, 504) and accepted is not True and err_code != "ESCROW_UNAVAILABLE")
        )
        if retryable_hold and (err_code == "ESCROW_HELD" or err_code in RETRYABLE_HOLD_CODES or rc == 503):
            diag = _probe_non_retryable_hold()
            if diag is not None:
                return rc, _attach_hold_diagnostics(resp, diag), attempts
        now_s = time.time()
        if not retryable_hold or wait_hold_s <= 0 or now_s >= deadline:
            return rc, resp, attempts
        if cmd_expires and now_s >= cmd_expires - 30:
            return rc, resp, attempts
        sleep_s = min(25.0, max(1.0, deadline - now_s))
        time.sleep(sleep_s)


def _infer_escrow_amount_micros(action: str, params: Dict[str, Any]) -> int:
    for key in ("amount", "price", "reserve"):
        if key in params and params[key] is not None:
            return parse_poa_to_micros(str(params[key]), allow_zero=True)
    return 0


def cmd_escrow_cmd(args: argparse.Namespace) -> int:
    action = args.action.strip()
    if action not in ALL_ESCROW_ACTIONS:
        raise ValueError(f"Unsupported escrow action: {action!r}")
    params = json.loads(args.params_json) if args.params_json else {}
    if not isinstance(params, dict):
        raise ValueError("--params-json must decode to a JSON object")
    params = validate_escrow_params(action, params)
    alias, wallet = load_wallet(args.wallet)
    ec = fetch_escrow_capabilities()
    wait_hold_s = max(0, int(getattr(args, "wait_hold", 0) or 0))
    if action not in LOCAL_ESCROW_ACTIONS:
        require_escrow_ready(ec, allow_transient_hold=(wait_hold_s > 0))

    amt_micros = _infer_escrow_amount_micros(action, params)
    amt_str = format_micros_to_poa(amt_micros)
    target = str(params.get("name") or params.get("auction") or params.get("parent") or params.get("intent") or action)
    is_spend = action in SPEND_ESCROW_ACTIONS
    binding = canonical_binding(
        op=f"escrow_{action}",
        wallet_alias=alias,
        actor=wallet["address"],
        target=target,
        amount_micros=amt_micros,
        params={"action": action, "params": params},
    )

    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Escrow {action} on {target} ({amt_str} POA) with {alias}")
        req_no_stage = bool(getattr(args, "no_stage", False))
        no_stage_allowed = (not require_button_confirm_enabled()) or (os.environ.get("POA_ALLOW_NO_STAGE", "").strip() == "1")
        skip_stage = req_no_stage and no_stage_allowed
        staged_ok = False
        if not skip_stage:
            staged_ok = stage_pending_action(
                token=tok["confirm_token"],
                script="poa_domains_cli.py",
                argv=["escrow-cmd", "--wallet", alias, "--action", action, "--params-json", json.dumps(params)],
                summary=f"Escrow {action} on {short_id(target) if len(target) > 24 else target} ({format_poa_human(amt_str)} POA)",
                kind="spend" if is_spend else "key",
                op=f"escrow_{action}",
                wallet_alias=alias,
                target=target,
                amount_poa=format_poa_human(amt_str),
                expires_at=int(tok["expires_at"]),
            ) is not None
        auto_notify = bool(args.notify) or (staged_ok and should_auto_notify_dry_run())
        fee_note = "2.5% protocol fee deducted from seller proceeds on sale; 0% extra buyer fee" if action in ("list", "open", "list-sub", "buy", "bid") else "0 POA registry fee"
        out = {
            "ok": True,
            "dry_run": True,
            "action": action,
            "is_spend": is_spend,
            "wallet": alias,
            "address": wallet["address"],
            "escrow_address": ec.get("address"),
            "registry_id": ec.get("registryId"),
            "amount_poa": amt_str,
            "fee_note": fee_note,
            "params": params,
            **public_confirm_fields(tok, staged=staged_ok),
            "expires_at": tok["expires_at"],
        }
        if req_no_stage and not no_stage_allowed:
            out["no_stage_ignored"] = True
            out["note"] = "--no-stage ignored while require_button_confirm is active (set POA_ALLOW_NO_STAGE=1 only for trusted internal callers)."
        print(json.dumps(out, indent=2))
        if auto_notify:
            preset = "confirm-spend" if is_spend else "confirm-key"
            send_preset(
                preset,
                text=(
                    f"{'🪙 Confirm Escrow Spend' if is_spend else '🔑 Confirm Escrow Action'}: {action}\n"
                    f"• Target: {short_id(target) if len(target) > 24 else target}\n"
                    f"• Amount: {format_poa_human(amt_str)} POA · Wallet: {alias}\n"
                    f"• Expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        if args.notify:
            notify_process_failed(f"Escrow {action}", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    if args.notify:
        notify_process_started(f"Escrow {action}", wallet=alias, details=f"{short_id(target) if len(target) > 24 else target} · {format_poa_human(amt_str)} POA")

    idem_key = args.idempotency_key or f"esc_{secrets.token_hex(12)}"
    expires = int(time.time()) + 1800
    env = sign_escrow_command(
        wallet["privkey"],
        registry_id=ec["registryId"],
        action=action,
        params=params,
        expires=expires,
        idempotency_key=idem_key,
    )
    entry_id = f"escrow_{idem_key}"
    jrec = {
        "entry_id": entry_id,
        "kind": "escrow_command",
        "action": action,
        "status": "UNKNOWN",
        "created_at": int(time.time()),
        "endpoint": "/v1/escrow/command",
        "envelope": env,
    }
    jpath = _save_journal(entry_id, jrec)

    route = "/v1/escrow/command"
    if action == "intent":
        route = "/v1/escrow/intent"
    elif action == "withdraw":
        route = "/v1/escrow/withdraw"

    try:
        rc, resp, attempts = _post_escrow_envelope(route, env, wait_hold_s=wait_hold_s)
        if 200 <= rc < 300:
            jrec["status"] = "SUCCEEDED"
            jrec["http_status"] = rc
            jrec["attempts"] = attempts
            jrec["response"] = resp
            _save_journal(entry_id, jrec)
            # Cache deposit intent binding so `poa_keys.py transfer` enforces exact payer/to/amount pre-check
            if action == "intent" and isinstance(resp, dict):
                intent_id_val, esc_addr = extract_intent_details(resp, fallback_escrow_addr=str(ec.get("address") or ""))
                if intent_id_val:
                    record_escrow_intent(
                        str(intent_id_val),
                        payer=wallet["address"],
                        escrow_address=esc_addr,
                        amount_poa=amt_str,
                    )
            print(json.dumps({"ok": True, "entry_id": entry_id, "http_status": rc, "attempts": attempts, "response": resp}, indent=2))
            if args.notify:
                notify_process_completed(
                    f"Escrow {action} ({short_id(target) if len(target) > 24 else target})",
                    process_id=entry_id,
                    summary=f"{format_poa_human(amt_str)} POA" if amt_micros else "OK",
                    preset="post",
                )
            return 0
        status_lbl, err_code, reg_code, err_msg = _classify_escrow_response(rc, resp)
        full_code = f"{err_code}:{reg_code}" if reg_code else err_code
        # Smart recovery for ESCROW_TITLE_RESERVED on list/open (e.g. `pertain` already live!)
        if action in ("list", "open") and err_code == "ESCROW_TITLE_RESERVED" and params.get("name"):
            chk_nm = str(params["name"]).strip().lower()
            for ph in ("live", "queued"):
                c_m, m_body = rest_request("GET", "/v1/escrow/market", query={"phase": ph, "name": chk_nm, "limit": "5"})
                if c_m == 200 and isinstance(m_body, dict):
                    for it in m_body.get("items") or []:
                        if (
                            isinstance(it, dict)
                            and str(it.get("name") or "").lower() == chk_nm
                            and str(it.get("status") or "").upper() == "OPEN"
                            and str(it.get("seller") or "") == wallet["address"]
                        ):
                            jrec["status"] = "ALREADY_LISTED"
                            jrec["http_status"] = rc
                            jrec["existing_listing"] = it
                            _save_journal(entry_id, jrec)
                            print(json.dumps({
                                "ok": True,
                                "already_listed": True,
                                "status": "ALREADY_LISTED",
                                "name": chk_nm,
                                "phase": ph,
                                "listing_id": it.get("id"),
                                "price": it.get("price"),
                                "kind": it.get("kind"),
                                "note": f"{chk_nm} is already live on the market ({it.get('price')} POA) — no duplicate listing needed.",
                            }, indent=2))
                            return 0
        jrec["status"] = status_lbl
        jrec["http_status"] = rc
        jrec["attempts"] = attempts
        jrec["registry_code"] = reg_code
        jrec["response"] = resp
        _save_journal(entry_id, jrec)
        out_err: Dict[str, Any] = {
            "ok": False,
            "status": status_lbl,
            "code": err_code,
            "entry_id": entry_id,
            "http_status": rc,
            "attempts": attempts,
            "response": resp,
            "journal": str(jpath),
        }
        if reg_code:
            out_err["registryCode"] = reg_code
        print(json.dumps(out_err, indent=2))
        if args.notify:
            if status_lbl == "UNKNOWN":
                notify_process_in_flight(
                    f"Escrow {action} ({short_id(target) if len(target) > 24 else target})",
                    process_id=entry_id,
                    state="BROADCAST_UNKNOWN",
                    details=f"HTTP {rc} ({full_code})",
                    safety_status=f"🔒 DO NOT RESEND — packet saved ({short_id(entry_id)}).",
                    preset="post",
                )
            else:
                notify_process_failed(
                    f"Escrow {action} ({short_id(target) if len(target) > 24 else target})",
                    process_id=entry_id,
                    error_code=full_code,
                    reason=err_msg[:220],
                    safety_status="🛡️ 0 POA spent.",
                )
        return 4 if status_lbl == "UNKNOWN" else 3
    except Exception as e:
        jrec["status"] = "UNKNOWN"
        jrec["error"] = redact_secrets(str(e))
        _save_journal(entry_id, jrec)
        if args.notify:
            notify_process_in_flight(
                f"Escrow {action} ({short_id(target) if len(target) > 24 else target})",
                process_id=entry_id,
                state="BROADCAST_UNKNOWN",
                details=redact_secrets(str(e))[:180],
                safety_status=f"🔒 DO NOT RESEND — packet saved ({short_id(entry_id)}).",
                preset="post",
            )
        print(json.dumps({"ok": False, "status": "UNKNOWN", "entry_id": entry_id, "error": redact_secrets(str(e))}, indent=2))
        return 4


def cmd_buy_new(args: argparse.Namespace) -> int:
    """
    Purchase an available root domain using credited POA in escrow:
    1) Fetches live quote & capabilities, verifies availability & standard (100 POA) vs premium (1000 POA) price.
    2) Builds metadata witness via MCP `build_metadata_witness`.
    3) Locally signs `issueFromTreasury` registry packet (`maxTotal:"0"`, deadline >= 10m ahead).
    4) Locally signs escrow `issue {name, amount, registration}` command.
    5) Requires --dry-run -> HMAC confirm token -> --confirm <token>.
    """
    alias, wallet = load_wallet(args.wallet)
    caps = fetch_capabilities()
    ec = fetch_escrow_capabilities()
    wait_hold_s = max(0, int(getattr(args, "wait_hold", 0) or 0))
    require_escrow_ready(ec, allow_transient_hold=(wait_hold_s > 0))

    q_res = mcp_call("quote_domain", {"name": args.name})
    quote = q_res.get("data") if isinstance(q_res.get("data"), dict) else {}
    if not q_res.get("ok"):
        err_code = str(quote.get("code") or q_res.get("error") or "QUOTE_FAILED")
        err_msg = str(quote.get("message") or "").strip()
        hint = ""
        if err_code == "UNSUPPORTED_NAME" and "\ufe0f" in args.name:
            bare = args.name.replace("\ufe0f", "")
            q_bare = mcp_call("quote_domain", {"name": bare})
            qb = q_bare.get("data") if isinstance(q_bare.get("data"), dict) else {}
            if q_bare.get("ok") and qb:
                if qb.get("available"):
                    hint = f" Hint: '{bare}' (without variation selector) is available at {format_poa_human(str(qb.get('poaPrice') or ''))} POA."
                elif qb.get("owner"):
                    hint = f" Hint: '{bare}' (without variation selector) is valid but already owned by {short_id(str(qb.get('owner')))}."
        raise RuntimeError(f"Domain '{args.name}' rejected ({err_code}{(': ' + err_msg) if err_msg else ''}).{hint}")
    if not quote.get("available"):
        reason_parts = []
        if quote.get("owner"):
            reason_parts.append(f"owner={short_id(str(quote.get('owner')))}")
        if quote.get("blockedBy"):
            reason_parts.append(f"blockedBy={quote.get('blockedBy')}")
        if quote.get("code"):
            reason_parts.append(f"code={quote.get('code')}")
        detail = ", ".join(reason_parts) or "unavailable"
        raise RuntimeError(f"Domain '{args.name}' is not available ({detail}).")

    canonical_name = str(quote.get("name") or args.name).strip()
    tier = str(quote.get("tier") or "")
    price_poa = str(quote.get("poaPrice") or ec.get("newNameCheckout", {}).get("prices", {}).get("standard", "100.000000"))
    price_micros = parse_poa_to_micros(price_poa, allow_zero=False)
    price_poa = format_micros_to_poa(price_micros)

    binding = canonical_binding(
        op="buy_new_domain",
        wallet_alias=alias,
        actor=wallet["address"],
        target=canonical_name,
        amount_micros=price_micros,
        params={"name": canonical_name, "amount": price_poa, "description": args.description or ""},
    )

    if args.dry_run or not args.confirm:
        esc_avail_micros: Optional[int] = None
        try:
            esc_avail_micros = fetch_escrow_available_micros(wallet, ec)
        except Exception:
            esc_avail_micros = None
        shortfall_micros = max(0, price_micros - esc_avail_micros) if esc_avail_micros is not None else None
        sufficient_escrow = (esc_avail_micros >= price_micros) if esc_avail_micros is not None else None
        tok = mint_token(binding, summary=f"Buy new permanent domain '{canonical_name}' for {price_poa} POA using {alias}")
        stage_pending_action(
            token=tok["confirm_token"],
            script="poa_domains_cli.py",
            argv=["buy-new", "--wallet", alias, "--name", canonical_name] + (["--description", args.description] if args.description else []),
            summary=f"Buy {canonical_name} ({format_poa_human(price_poa)} POA)",
            kind="large" if price_micros > 1_000_000_000 else "spend",
            op="buy_new",
            wallet_alias=alias,
            target=canonical_name,
            amount_poa=format_poa_human(price_poa),
            expires_at=int(tok["expires_at"]),
        )
        out: Dict[str, Any] = {
            "ok": True,
            "dry_run": True,
            "name": canonical_name,
            "tier": tier or ("premium" if price_micros >= 1_000_000_000 else "standard"),
            "price_poa": price_poa,
            "price_micros": str(price_micros),
            "wallet": alias,
            "address": wallet["address"],
            "escrow_address": ec.get("address"),
            "escrow_available_poa": format_micros_to_poa(esc_avail_micros) if esc_avail_micros is not None else None,
            "sufficient_escrow": sufficient_escrow,
            "shortfall_poa": format_micros_to_poa(shortfall_micros) if shortfall_micros is not None else None,
            "note": (
                f"Escrow short by {format_poa_human(format_micros_to_poa(shortfall_micros))} POA — fund escrow first via poa_batch.py fund-escrow."
                if shortfall_micros and shortfall_micros > 0
                else "Escrow balance covers checkout — ready to confirm."
            ),
            "confirm_token": tok["confirm_token"],
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            short_warn = ""
            if shortfall_micros and shortfall_micros > 0:
                short_warn = (
                    f"\n⚠️ Escrow short by {format_poa_human(format_micros_to_poa(shortfall_micros))} POA "
                    f"(has {format_poa_human(format_micros_to_poa(esc_avail_micros or 0))} / needs {format_poa_human(price_poa)})"
                )
            send_preset(
                "confirm-spend",
                text=(
                    f"🌐 Confirm Domain Purchase: {canonical_name}\n"
                    f"• Price: {format_poa_human(price_poa)} POA ({out['tier']}, permanent)\n"
                    f"• Wallet: {alias} ({short_id(wallet['address'])})\n"
                    f"• Expires in {tok['ttl_s']}s{short_warn}"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        if args.notify:
            notify_process_failed(f"Buy Domain ({canonical_name})", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    if args.notify:
        notify_process_started(f"Buy {canonical_name}", wallet=alias, details=f"{format_poa_human(price_poa)} POA")

    try:
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_w = ex.submit(
                mcp_call,
                "build_metadata_witness",
                {"name": canonical_name, "description": args.description or f"PoA Domains metadata for {canonical_name}"},
            )
            override_nonce = getattr(args, "nonce", None)
            f_n = ex.submit(fetch_registry_nonce, wallet["address"]) if override_nonce is None else None
            w_res = f_w.result()
            nonce = int(override_nonce) if override_nonce is not None else int(f_n.result())
        if not w_res.get("ok") or not isinstance(w_res.get("data"), dict):
            raise RuntimeError(f"build_metadata_witness failed: {w_res}")
        metadata = w_res["data"]
        now_s = int(time.time())
        reg_packet, intent_id = sign_registry_intent(
            wallet["privkey"],
            capabilities=caps,
            action="issueFromTreasury",
            params={
                "name": canonical_name,
                "asset": "POA",
                "price": str(price_micros),
                "expectedDeedId": None,
                "expectedVersion": 0,
                "metadata": metadata,
            },
            nonce=nonce,
            not_before=now_s - 60,
            deadline=now_s + 1800,
            max_total="0",
            max_network_fee="0",
        )
        idem_key = f"issue_{secrets.token_hex(12)}"
        esc_env = sign_escrow_command(
            wallet["privkey"],
            registry_id=ec["registryId"],
            action="issue",
            params={"name": canonical_name, "amount": price_poa, "registration": reg_packet},
            expires=now_s + 1800,
            idempotency_key=idem_key,
        )
        entry_id = f"buynew_{idem_key}"
        jrec = {
            "entry_id": entry_id,
            "kind": "escrow_issue",
            "name": canonical_name,
            "intent_id": intent_id,
            "status": "UNKNOWN",
            "created_at": now_s,
            "endpoint": "/v1/escrow/command",
            "envelope": esc_env,
        }
        _save_journal(entry_id, jrec)

        rc, resp, attempts = _post_escrow_envelope("/v1/escrow/command", esc_env, wait_hold_s=wait_hold_s)
        if 200 <= rc < 300:
            jrec["status"] = "SUCCEEDED"
            jrec["http_status"] = rc
            jrec["attempts"] = attempts
            jrec["response"] = resp
            _save_journal(entry_id, jrec)
            print(json.dumps({"ok": True, "entry_id": entry_id, "intent_id": intent_id, "http_status": rc, "attempts": attempts, "response": resp}, indent=2))
            if args.notify:
                notify_process_completed(
                    f"Minted {canonical_name}",
                    process_id=entry_id,
                    summary=f"{alias} · {format_poa_human(price_poa)} POA",
                    receipt=short_id(intent_id),
                    preset="post",
                )
            return 0
        status_lbl, err_code, reg_code, err_msg = _classify_escrow_response(rc, resp)
        full_code = f"{err_code}:{reg_code}" if reg_code else err_code
        jrec["status"] = status_lbl
        jrec["http_status"] = rc
        jrec["attempts"] = attempts
        jrec["registry_code"] = reg_code
        jrec["response"] = resp
        _save_journal(entry_id, jrec)
        out_err: Dict[str, Any] = {
            "ok": False,
            "status": status_lbl,
            "code": err_code,
            "entry_id": entry_id,
            "http_status": rc,
            "attempts": attempts,
            "response": resp,
        }
        if reg_code:
            out_err["registryCode"] = reg_code
        print(json.dumps(out_err, indent=2))
        if args.notify:
            if status_lbl == "UNKNOWN":
                notify_process_in_flight(
                    f"Buy {args.name}",
                    process_id=entry_id,
                    state="BROADCAST_UNKNOWN",
                    details=f"HTTP {rc} ({full_code})",
                    safety_status=f"🔒 DO NOT RESEND — packet saved ({short_id(entry_id)}).",
                    preset="post",
                )
            else:
                notify_process_failed(
                    f"Buy {args.name}",
                    process_id=entry_id,
                    error_code=full_code,
                    reason=err_msg[:220],
                    safety_status="🛡️ 0 POA debited.",
                )
        return 4 if status_lbl == "UNKNOWN" else 3
    except Exception as e:
        if args.notify:
            notify_process_failed(
                f"Buy {args.name}",
                step="Prepare / Sign",
                error_code="PREPARE_ERROR",
                reason=str(e),
            )
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 5


def cmd_buy_sub(args: argparse.Namespace) -> int:
    """
    Mint a permanent subdomain (`label.parent`) under an open subname listing (PR #231):
    1) Reads live open listing from GET /v1/escrow/subnames?parent=<parent> (`id`, `price`, `parentDeedId`, `ownerVersion`)
       and resolves parent deed (`generation`, fallback `id`/`ownerVersion`).
    2) Calls `build_metadata_witness(name, parentId=parentDeedId)` so `rightsHash` binds `parentDeedId`.
    3) Locally signs `issueSubname` (`maxTotal:"0"`, `maxNetworkFee:"0"`) + escrow `buy-sub`.
    4) Enforces `--dry-run` -> HMAC confirm token -> `--confirm`, posts with `timeout=95s` + optional `--wait-hold`.
    """
    full_name = args.name.strip()
    if "." not in full_name or full_name.startswith(".") or full_name.endswith("."):
        raise ValueError(f"Subdomain name must look like 'label.parent', got {full_name!r}")
    parent = full_name.split(".", 1)[1]
    alias, wallet = load_wallet(args.wallet)
    caps = fetch_capabilities()
    ec = fetch_escrow_capabilities()
    wait_hold_s = max(0, int(getattr(args, "wait_hold", 0) or 0))
    require_escrow_ready(ec, allow_transient_hold=(wait_hold_s > 0))

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_sub = ex.submit(rest_request, "GET", "/v1/escrow/subnames", query={"parent": parent})
        f_res = ex.submit(mcp_call, "resolve_domain", {"name": parent})
        rc_s, sub_data = f_sub.result()
        res_parent = f_res.result()

    if rc_s != 200 or not isinstance(sub_data, dict):
        raise RuntimeError(f"Failed to read /v1/escrow/subnames?parent={parent} (HTTP {rc_s})")
    listings = [
        it for it in (sub_data.get("items") or [])
        if isinstance(it, dict) and str(it.get("status", "")).upper() == "OPEN"
    ]
    chosen = None
    if args.listing:
        chosen = next((it for it in listings if it.get("id") == args.listing), None)
    elif listings:
        chosen = listings[-1]
    if not chosen:
        raise RuntimeError(f"ESCROW_SUB_CLOSED: No OPEN subname listing found under '{parent}'.")

    parent_deed = ((res_parent.get("data") or {}).get("deed") or {}) if res_parent.get("ok") else {}
    parent_deed_id = str(chosen.get("parentDeedId") or parent_deed.get("id") or "")
    parent_owner_version = chosen.get("ownerVersion")
    if parent_owner_version is None:
        parent_owner_version = parent_deed.get("ownerVersion")
    parent_gen = parent_deed.get("generation")
    if not parent_deed_id or parent_owner_version is None or parent_gen is None:
        raise RuntimeError(
            f"Could not resolve parent deed fields for '{parent}' "
            f"(parentDeedId={parent_deed_id!r}, ownerVersion={parent_owner_version!r}, generation={parent_gen!r})."
        )

    listing_id = str(chosen["id"])
    price_raw = str(args.price or chosen.get("price") or "100.000000")
    price_micros = parse_poa_to_micros(price_raw, allow_zero=False)
    price_poa = format_micros_to_poa(price_micros)

    binding = canonical_binding(
        op="buy_sub_domain",
        wallet_alias=alias,
        actor=wallet["address"],
        target=full_name,
        amount_micros=price_micros,
        params={"listing": listing_id, "name": full_name, "amount": price_poa, "parentDeedId": parent_deed_id},
    )

    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Buy subdomain '{full_name}' for {price_poa} POA using {alias}")
        stage_pending_action(
            token=tok["confirm_token"],
            script="poa_domains_cli.py",
            argv=["buy-sub", "--wallet", alias, "--name", full_name],
            summary=f"Buy subdomain {full_name} ({format_poa_human(price_poa)} POA)",
            kind="large" if price_micros > 1_000_000_000 else "spend",
            op="buy_sub",
            wallet_alias=alias,
            target=full_name,
            amount_poa=format_poa_human(price_poa),
            expires_at=int(tok["expires_at"]),
        )
        out = {
            "ok": True,
            "dry_run": True,
            "name": full_name,
            "parent": parent,
            "listing": listing_id,
            "parentDeedId": parent_deed_id,
            "parentOwnerVersion": int(parent_owner_version),
            "expectedGeneration": int(parent_gen),
            "price_poa": price_poa,
            "price_micros": str(price_micros),
            "wallet": alias,
            "address": wallet["address"],
            "confirm_token": tok["confirm_token"],
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            send_preset(
                "confirm-spend",
                text=(
                    f"🌿 Confirm Subdomain Buy: {full_name}\n"
                    f"• Price: {format_poa_human(price_poa)} POA · Wallet: {alias}\n"
                    f"• Expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        if args.notify:
            notify_process_failed(f"Buy Subdomain ({full_name})", error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    if args.notify:
        notify_process_started(f"Buy {full_name}", wallet=alias, details=f"{format_poa_human(price_poa)} POA")

    try:
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_w = ex.submit(
                mcp_call,
                "build_metadata_witness",
                {
                    "name": full_name,
                    "parentId": parent_deed_id,
                    "description": args.description or f"PoA Domains metadata for {full_name}",
                },
            )
            override_nonce = getattr(args, "nonce", None)
            f_n = ex.submit(fetch_registry_nonce, wallet["address"]) if override_nonce is None else None
            w_res = f_w.result()
            nonce = int(override_nonce) if override_nonce is not None else int(f_n.result())
        if not w_res.get("ok") or not isinstance(w_res.get("data"), dict):
            raise RuntimeError(f"build_metadata_witness failed: {w_res}")
        metadata = w_res["data"]
        now_s = int(time.time())
        reg_packet, intent_id = sign_registry_intent(
            wallet["privkey"],
            capabilities=caps,
            action="issueSubname",
            params={
                "name": full_name,
                "parentDeedId": parent_deed_id,
                "parentOwnerVersion": int(parent_owner_version),
                "asset": "POA",
                "price": str(price_micros),
                "expectedGeneration": int(parent_gen),
                "metadata": metadata,
            },
            nonce=nonce,
            not_before=now_s - 60,
            deadline=now_s + 1800,
            max_total="0",
            max_network_fee="0",
        )
        idem_key = f"buysub_{secrets.token_hex(12)}"
        esc_env = sign_escrow_command(
            wallet["privkey"],
            registry_id=ec["registryId"],
            action="buy-sub",
            params={"listing": listing_id, "name": full_name, "amount": price_poa, "registration": reg_packet},
            expires=now_s + 1800,
            idempotency_key=idem_key,
        )
        entry_id = f"buysub_{idem_key}"
        jrec = {
            "entry_id": entry_id,
            "kind": "escrow_buy_sub",
            "action": "buy-sub",
            "name": full_name,
            "intent_id": intent_id,
            "status": "UNKNOWN",
            "created_at": now_s,
            "endpoint": "/v1/escrow/command",
            "envelope": esc_env,
        }
        _save_journal(entry_id, jrec)

        rc, resp, attempts = _post_escrow_envelope("/v1/escrow/command", esc_env, wait_hold_s=wait_hold_s)
        if 200 <= rc < 300:
            jrec["status"] = "SUCCEEDED"
            jrec["http_status"] = rc
            jrec["attempts"] = attempts
            jrec["response"] = resp
            _save_journal(entry_id, jrec)
            print(json.dumps({"ok": True, "entry_id": entry_id, "intent_id": intent_id, "http_status": rc, "attempts": attempts, "response": resp}, indent=2))
            if args.notify:
                notify_process_completed(
                    f"Minted {full_name}",
                    process_id=entry_id,
                    summary=f"{alias} · {format_poa_human(price_poa)} POA",
                    receipt=short_id(intent_id),
                    preset="post",
                )
            return 0
        status_lbl, err_code, reg_code, err_msg = _classify_escrow_response(rc, resp)
        full_code = f"{err_code}:{reg_code}" if reg_code else err_code
        jrec["status"] = status_lbl
        jrec["http_status"] = rc
        jrec["attempts"] = attempts
        jrec["registry_code"] = reg_code
        jrec["response"] = resp
        _save_journal(entry_id, jrec)
        out_err: Dict[str, Any] = {
            "ok": False,
            "status": status_lbl,
            "code": err_code,
            "entry_id": entry_id,
            "http_status": rc,
            "attempts": attempts,
            "response": resp,
        }
        if reg_code:
            out_err["registryCode"] = reg_code
        print(json.dumps(out_err, indent=2))
        if args.notify:
            if status_lbl == "UNKNOWN":
                notify_process_in_flight(
                    f"Buy {full_name}",
                    process_id=entry_id,
                    state="BROADCAST_UNKNOWN",
                    details=f"HTTP {rc} ({full_code})",
                    safety_status=f"🔒 DO NOT RESEND — packet saved ({short_id(entry_id)}).",
                    preset="post",
                )
            else:
                notify_process_failed(
                    f"Buy {full_name}",
                    process_id=entry_id,
                    error_code=full_code,
                    reason=err_msg[:220],
                    safety_status="🛡️ 0 POA debited.",
                )
        return 4 if status_lbl == "UNKNOWN" else 3
    except Exception as e:
        if args.notify:
            notify_process_failed(f"Buy {full_name}", step="Prepare / Sign", error_code="PREPARE_ERROR", reason=str(e))
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 5


def cmd_sign_command(args: argparse.Namespace) -> int:
    """
    Verify & sign a user-supplied `poa-domains.escrow.v1` JSON command (e.g. copied from the
    poadomains.link web UI) verbatim as canonical sorted-key UTF-8 JSON with Ed25519 base58.
    Auto-matches `command.actor` to a vaulted wallet if `--wallet` is omitted.
    Never reveals private key. Optionally submits to `/v1/escrow/*` (confirm-gated, `--wait-hold`).
    """
    raw_text = Path(args.file).read_text(encoding="utf-8") if args.file else (args.json_str or "")
    if not raw_text.strip():
        raise ValueError("Provide --json '<command_json>' or --file <path>")
    parsed = json.loads(raw_text)
    command = parsed["command"] if (isinstance(parsed, dict) and isinstance(parsed.get("command"), dict)) else parsed
    if not isinstance(command, dict):
        raise ValueError("Input must decode to an escrow command JSON object.")

    actor = str(command.get("actor") or "").strip()
    if args.wallet:
        alias, wallet = load_wallet(args.wallet)
    else:
        alias, wallet = load_wallet_by_address(actor)

    ec = fetch_escrow_capabilities()
    action = str(command.get("action") or "").strip()
    params = command.get("params") if isinstance(command.get("params"), dict) else {}
    validate_escrow_params(action, params)

    if command.get("chainId") != CHAIN_ID:
        raise ValueError(f"CHAIN_MISMATCH: command.chainId={command.get('chainId')!r} != {CHAIN_ID!r}")
    if command.get("registryId") != ec.get("registryId"):
        raise ValueError(f"REGISTRY_MISMATCH: command.registryId={command.get('registryId')!r} != live {ec.get('registryId')!r}")
    now_s = int(time.time())
    if int(command.get("expires") or 0) <= now_s:
        raise ValueError("ESCROW_COMMAND_EXPIRED: command.expires is in the past.")

    amt_micros = _infer_escrow_amount_micros(action, params)
    is_spend = action in SPEND_ESCROW_ACTIONS
    env = sign_exact_escrow_command(wallet["privkey"], command)
    cmd_hash = hashlib.sha256(canonical_json(command).encode("utf-8")).hexdigest()[:16]
    esc_headline, _ = format_escrow_state_human(ec)
    verification = {
        "wallet": alias,
        "actor": wallet["address"],
        "action": action,
        "is_spend": is_spend,
        "amount_poa": format_micros_to_poa(amt_micros),
        "chain_ok": True,
        "registry_ok": True,
        "checkout_status": esc_headline,
        "held": bool(ec.get("held")),
        "paused": bool(ec.get("paused")),
        "expires_in_s": int(command["expires"]) - now_s,
    }

    if not args.submit:
        print(json.dumps({"ok": True, "signed": env, "verification": verification}, indent=2))
        return 0

    if action not in LOCAL_ESCROW_ACTIONS:
        require_escrow_ready(ec, allow_transient_hold=True)

    binding = canonical_binding(
        op=f"sign_submit_{action}",
        wallet_alias=alias,
        actor=wallet["address"],
        target=str(params.get("name") or params.get("auction") or params.get("parent") or cmd_hash),
        amount_micros=amt_micros,
        params={"cmd_hash": cmd_hash, "action": action},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Submit signed {action} ({alias})")
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "signed": env,
                    "verification": verification,
                    "confirm_token": tok["confirm_token"],
                    "expires_at": tok["expires_at"],
                },
                indent=2,
            )
        )
        if args.notify:
            send_preset(
                "confirm-spend" if is_spend else "confirm-key",
                text=(
                    f"{'🪙 Confirm Spend' if is_spend else '🔑 Confirm Action'}: {action} ({alias})\n"
                    f"• Target: {params.get('name') or params.get('parent') or short_id(str(params.get('auction') or ''))}\n"
                    f"• Status: {esc_headline} · expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    route = "/v1/escrow/command"
    if action == "intent":
        route = "/v1/escrow/intent"
    elif action == "withdraw":
        route = "/v1/escrow/withdraw"

    entry_id = f"signcmd_{command.get('key') or cmd_hash}"
    jrec: Dict[str, Any] = {
        "entry_id": entry_id,
        "kind": "escrow_command",
        "action": action,
        "status": "UNKNOWN",
        "created_at": now_s,
        "endpoint": route,
        "envelope": env,
    }
    _save_journal(entry_id, jrec)
    wait_hold_s = max(0, int(getattr(args, "wait_hold", 0) or 0))
    rc, resp, attempts = _post_escrow_envelope(route, env, wait_hold_s=wait_hold_s)
    status_lbl, err_code, reg_code, err_msg = _classify_escrow_response(rc, resp)
    jrec["status"] = status_lbl
    jrec["http_status"] = rc
    jrec["attempts"] = attempts
    jrec["registry_code"] = reg_code
    jrec["response"] = resp
    _save_journal(entry_id, jrec)
    out = {
        "ok": 200 <= rc < 300,
        "status": status_lbl,
        "entry_id": entry_id,
        "http_status": rc,
        "attempts": attempts,
        "signed": env,
        "verification": verification,
        "response": resp,
    }
    if reg_code:
        out["registryCode"] = reg_code
    print(json.dumps(out, indent=2))
    return 0 if 200 <= rc < 300 else (4 if status_lbl == "UNKNOWN" else 3)


def cmd_reprice(args: argparse.Namespace) -> int:
    """
    Change the price of an existing open listing in one step: cancels the old open listing
    (fixed `cancel` or subname `cancel-sub`) if present, then posts the new price (`>= 100 POA`).
    """
    name = args.name.strip()
    kind = args.kind
    price_micros = parse_poa_to_micros(args.price, allow_zero=False)
    price_poa = format_micros_to_poa(price_micros)
    if kind == "sub":
        validate_escrow_params("list-sub", {"parent": name, "price": price_poa})
    else:
        validate_escrow_params("list", {"name": name, "price": price_poa})

    alias, wallet = load_wallet(args.wallet)
    ec = fetch_escrow_capabilities()
    wait_hold_s = max(0, int(getattr(args, "wait_hold", 0) or 0))
    require_escrow_ready(ec, allow_transient_hold=(wait_hold_s > 0))

    existing_id: Optional[str] = None
    existing_price: Optional[str] = None
    if kind == "sub":
        rc_s, sub_data = rest_request("GET", "/v1/escrow/subnames", query={"parent": name})
        if rc_s == 200 and isinstance(sub_data, dict):
            for it in sub_data.get("items") or []:
                if isinstance(it, dict) and str(it.get("status", "")).upper() == "OPEN" and it.get("parent") == name:
                    existing_id = str(it.get("id"))
                    existing_price = str(it.get("price") or "")
                    break
    else:
        m_res = mcp_call("list_poa_auctions", {"name": name, "kind": "fixed"}, timeout=15)
        for it in ((m_res.get("data") or {}).get("items") or []):
            if isinstance(it, dict) and it.get("name") == name and str(it.get("status", "")).upper() == "OPEN":
                existing_id = str(it.get("id"))
                existing_price = str(it.get("price") or "")
                break

    binding = canonical_binding(
        op=f"reprice_{kind}",
        wallet_alias=alias,
        actor=wallet["address"],
        target=name,
        amount_micros=price_micros,
        params={"name": name, "kind": kind, "price": price_poa, "cancel_id": existing_id or ""},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Reprice {name} to {format_poa_human(price_poa)} POA ({alias})")
        stage_pending_action(
            token=tok["confirm_token"],
            script="poa_domains_cli.py",
            argv=["reprice", "--wallet", alias, "--name", name, "--price", price_poa, "--kind", kind],
            summary=f"Reprice {name} to {format_poa_human(price_poa)} POA ({alias})",
            kind="key",
            op=f"reprice_{kind}",
            wallet_alias=alias,
            target=name,
            amount_poa=format_poa_human(price_poa),
            expires_at=int(tok["expires_at"]),
        )
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "name": name,
                    "kind": kind,
                    "wallet": alias,
                    "existing_listing_id": existing_id,
                    "existing_price_poa": existing_price,
                    "new_price_poa": price_poa,
                    "confirm_token": tok["confirm_token"],
                    "expires_at": tok["expires_at"],
                },
                indent=2,
            )
        )
        if args.notify:
            old_s = f"{format_poa_human(existing_price)} → " if existing_price else ""
            send_preset(
                "confirm-key",
                text=(
                    f"🏷️ Confirm Reprice: {name}\n"
                    f"• {old_s}{format_poa_human(price_poa)} POA · Wallet: {alias}\n"
                    f"• Expires in {tok['ttl_s']}s"
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    cancelled_resp = None
    if existing_id:
        c_action = "cancel-sub" if kind == "sub" else "cancel"
        c_params = {"listing": existing_id} if kind == "sub" else {"auction": existing_id}
        c_env = sign_escrow_command(
            wallet["privkey"],
            registry_id=ec["registryId"],
            action=c_action,
            params=c_params,
            expires=int(time.time()) + 1500,
            idempotency_key=f"repc_{secrets.token_hex(8)}",
        )
        rc_c, cancelled_resp, _ = _post_escrow_envelope("/v1/escrow/command", c_env, wait_hold_s=wait_hold_s)
        if not (200 <= rc_c < 300):
            status_lbl, err_code, reg_code, err_msg = _classify_escrow_response(rc_c, cancelled_resp)
            print(json.dumps({"ok": False, "step": c_action, "status": status_lbl, "code": err_code, "registryCode": reg_code, "response": cancelled_resp}, indent=2))
            return 3

    l_action = "list-sub" if kind == "sub" else "list"
    l_params = {"parent": name, "price": price_poa} if kind == "sub" else {"name": name, "price": price_poa}
    l_key = f"repl_{secrets.token_hex(8)}"
    l_env = sign_escrow_command(
        wallet["privkey"],
        registry_id=ec["registryId"],
        action=l_action,
        params=l_params,
        expires=int(time.time()) + 1500,
        idempotency_key=l_key,
    )
    entry_id = f"reprice_{l_key}"
    jrec: Dict[str, Any] = {
        "entry_id": entry_id,
        "kind": "escrow_command",
        "action": l_action,
        "status": "UNKNOWN",
        "created_at": int(time.time()),
        "endpoint": "/v1/escrow/command",
        "envelope": l_env,
    }
    _save_journal(entry_id, jrec)
    rc_l, resp_l, attempts = _post_escrow_envelope("/v1/escrow/command", l_env, wait_hold_s=wait_hold_s)
    status_lbl, err_code, reg_code, err_msg = _classify_escrow_response(rc_l, resp_l)
    jrec["status"] = status_lbl
    jrec["http_status"] = rc_l
    jrec["response"] = resp_l
    _save_journal(entry_id, jrec)
    out = {
        "ok": 200 <= rc_l < 300,
        "name": name,
        "kind": kind,
        "cancelled_listing_id": existing_id,
        "new_price_poa": price_poa,
        "entry_id": entry_id,
        "http_status": rc_l,
        "attempts": attempts,
        "response": resp_l,
    }
    if reg_code:
        out["registryCode"] = reg_code
    print(json.dumps(out, indent=2))
    if args.notify and 200 <= rc_l < 300:
        notify_process_completed(f"Listed {name}", summary=f"{format_poa_human(price_poa)} POA ({alias})", preset="post")
    return 0 if 200 <= rc_l < 300 else 3


_MAX_TITLE_PARAMS_BYTES = 256 * 1024
_MAX_BIO_FILE_BYTES = 64 * 1024


def _read_utf8_text_arg(path_or_dash: str, *, max_bytes: int, label: str) -> str:
    """Read bounded UTF-8 text from a file path or '-' (stdin)."""
    if path_or_dash == "-":
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            raw_bytes = buf.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                raise ValueError(f"{label} from stdin exceeds {max_bytes} bytes")
            try:
                return raw_bytes.decode("utf-8")
            except UnicodeDecodeError as e:
                raise ValueError(f"{label} from stdin must be valid UTF-8: {e}") from e
        text = sys.stdin.read(max_bytes + 1)
        if len(text.encode("utf-8")) > max_bytes:
            raise ValueError(f"{label} from stdin exceeds {max_bytes} bytes")
        return text

    p = Path(path_or_dash)
    if not p.is_file():
        raise FileNotFoundError(f"{label} not found: {path_or_dash}")
    if p.stat().st_size > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes: {path_or_dash}")
    raw_bytes = p.read_bytes()
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes: {path_or_dash}")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(f"{label} must be valid UTF-8: {e}") from e


def _load_title_params(params_json: Optional[str], params_file: Optional[str]) -> Dict[str, Any]:
    """Load title action params verbatim from inline JSON or UTF-8 file / '-' stdin."""
    if params_json is not None and params_file is not None:
        raise ValueError("Pass either --params-json or --params-file, not both")
    if params_json is None and params_file is None:
        raise ValueError("One of --params-json or --params-file is required")
    if params_file is not None:
        raw = _read_utf8_text_arg(params_file, max_bytes=_MAX_TITLE_PARAMS_BYTES, label="Params file")
    else:
        raw = params_json
        if len(raw.encode("utf-8")) > _MAX_TITLE_PARAMS_BYTES:
            raise ValueError(f"Inline --params-json exceeds {_MAX_TITLE_PARAMS_BYTES} bytes")
    params = json.loads(raw)
    if not isinstance(params, dict):
        raise ValueError("Title params JSON must be a JSON object")
    return params


def _normalize_profile_bio(raw: str, *, from_file: bool = False) -> str:
    """Normalize CRLF/CR to LF for profile MDX/text, reject tabs and disallowed controls."""
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    if from_file and text.endswith("\n"):
        # Strip one trailing POSIX EOF newline so a 40-line file stays 40 lines.
        text = text[:-1]
    if "\t" in text:
        raise ValueError("Profile bio contains tab character(s) (\\t); replace tabs with spaces before submitting")
    # Fail fast locally on any other disallowed C0 control character or lone surrogate.
    canonical_json(text)
    return text


def _execute_title_action(
    args: argparse.Namespace,
    *,
    action: str,
    params: Dict[str, Any],
    label: Optional[str] = None,
    extra_dry_run: Optional[Dict[str, Any]] = None,
    extra_result: Optional[Dict[str, Any]] = None,
) -> int:
    """Shared sign, simulate_intent preflight, confirm, journal, and submit flow for title actions."""
    if action not in TITLE_ACTIONS:
        raise ValueError(f"Unsupported title action: {action!r}. Allowed: {sorted(TITLE_ACTIONS)}")
    alias, wallet = load_wallet(args.wallet)
    caps = fetch_capabilities()
    nonce = fetch_registry_nonce(wallet["address"])
    now_s = int(time.time())
    target = str(
        params.get("name")
        or params.get("targetName")
        or params.get("couponName")
        or params.get("auctionId")
        or params.get("offerId")
        or action
    )
    op_label = label or f"Title Action ({action})"

    binding = canonical_binding(
        op=f"title_{action}",
        wallet_alias=alias,
        actor=wallet["address"],
        target=target,
        amount_micros=0,
        params={"action": action, "params": params},
    )

    # Always build a preflight packet to simulate before prompting the user
    packet, intent_id = sign_registry_intent(
        wallet["privkey"],
        capabilities=caps,
        action=action,
        params=params,
        nonce=nonce,
        not_before=now_s - 60,
        deadline=now_s + 1200,
        max_total="0",
        max_network_fee="0",
    )
    sim = mcp_call("simulate_intent", packet)

    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Title action {action} on {target} with {alias}")
        stage_pending_action(
            token=tok["confirm_token"],
            script="poa_domains_cli.py",
            argv=["title", "--wallet", alias, "--action", action, "--params-json", json.dumps(params)],
            summary=f"{action} on {target} ({alias})",
            kind="key",
            op=f"title_{action}",
            wallet_alias=alias,
            target=target,
            expires_at=int(tok["expires_at"]),
        )
        warn = "WARNING: Transferring a domain automatically resets its active profile, records, and primary-name binding!" if action == "transfer" else ""
        out: Dict[str, Any] = {
            "ok": True,
            "dry_run": True,
            "action": action,
            "wallet": alias,
            "address": wallet["address"],
            "nonce": nonce,
            "intent_id": intent_id,
            "preview": sim.get("data"),
            "wouldSucceed": (sim.get("data") or {}).get("wouldSucceed"),
            "warning": warn,
            "confirm_token": tok["confirm_token"],
            "expires_at": tok["expires_at"],
        }
        if extra_dry_run:
            out.update(extra_dry_run)
        print(json.dumps(out, indent=2))
        if args.notify:
            send_preset(
                "confirm-key",
                text=(
                    f"🔑 Verify Registry Title Action\n"
                    f"• Action: {action}\n"
                    f"• Target: {target}\n"
                    f"• Wallet: {alias} ({wallet['address']})\n"
                    f"• Preflight wouldSucceed: {(sim.get('data') or {}).get('wouldSucceed')}\n"
                    f"• Spend: 0 POA | Expires in {tok['ttl_s']}s"
                    + (f"\n⚠️ {warn}" if warn else "")
                ),
            )
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        if args.notify:
            notify_process_failed(op_label, error_code=code, reason=msg)
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 3

    if not (sim.get("data") or {}).get("wouldSucceed"):
        err_msg = f"Preflight simulate_intent failed: {sim.get('data')}"
        if args.notify:
            notify_process_failed(op_label, step="simulate_intent preflight", reason=err_msg)
        print(json.dumps({"ok": False, "error": err_msg, "preview": sim}, indent=2))
        return 3

    if args.notify:
        notify_process_started(op_label, wallet=alias, details=f"target={target}")

    entry_id = f"title_{intent_id[:16]}"
    jrec = {
        "entry_id": entry_id,
        "kind": "registry_intent",
        "action": action,
        "intent_id": intent_id,
        "status": "UNKNOWN",
        "created_at": now_s,
        "endpoint": "/v1/intents",
        "packet": packet,
    }
    _save_journal(entry_id, jrec)

    sub = mcp_call("submit_intent", packet)
    if sub.get("ok"):
        jrec["status"] = "SUCCEEDED"
        jrec["response"] = sub.get("data")
        _save_journal(entry_id, jrec)
        res_out: Dict[str, Any] = {"ok": True, "entry_id": entry_id, "intent_id": intent_id, "result": sub.get("data")}
        if extra_result:
            res_out.update(extra_result)
        print(json.dumps(res_out, indent=2))
        if args.notify:
            notify_process_completed(
                op_label,
                process_id=entry_id,
                summary=f"Committed for {target}",
                receipt=f"intentId={intent_id}",
                preset="post",
            )
        return 0
    jrec["status"] = "UNKNOWN"
    jrec["response"] = sub
    _save_journal(entry_id, jrec)
    if args.notify:
        notify_process_in_flight(
            op_label,
            process_id=entry_id,
            state="BROADCAST_UNKNOWN",
            details=f"submit_intent returned non-ok response: {redact_secrets(str(sub)[:180])}",
            safety_status=f"🔒 DO NOT RESEND — check receipt {intent_id} before resending saved packet {entry_id}.",
            preset="post",
        )
    print(json.dumps({"ok": False, "entry_id": entry_id, "intent_id": intent_id, "result": sub}, indent=2))
    return 4


def cmd_title(args: argparse.Namespace) -> int:
    """Sign, preflight (`simulate_intent`), confirm, and submit a registry title action."""
    action = args.action.strip()
    if action not in TITLE_ACTIONS:
        raise ValueError(f"Unsupported title action: {action!r}. Allowed: {sorted(TITLE_ACTIONS)}")
    params = _load_title_params(getattr(args, "params_json", None), getattr(args, "params_file", None))
    return _execute_title_action(args, action=action, params=params)


def cmd_set_profile(args: argparse.Namespace) -> int:
    """Build a profile metadata witness via MCP `build_profile_witness`, preflight, confirm, and submit."""
    name = args.name.strip().lower()
    if not name:
        raise ValueError("Domain --name is required")

    witness_args: Dict[str, Any] = {"name": name}
    bio_inline = getattr(args, "bio", None)
    bio_file = getattr(args, "bio_file", None)
    if bio_inline is not None and bio_file is not None:
        raise ValueError("Pass either --bio or --bio-file, not both")
    if bio_inline is not None:
        witness_args["description"] = _normalize_profile_bio(bio_inline, from_file=False)
    elif bio_file is not None:
        raw_bio = _read_utf8_text_arg(bio_file, max_bytes=_MAX_BIO_FILE_BYTES, label="Bio file")
        witness_args["description"] = _normalize_profile_bio(raw_bio, from_file=True)

    if getattr(args, "poa", None) is not None:
        witness_args["poa"] = args.poa.strip()

    for field, clear_attr in (("btc", "clear_btc"), ("eth", "clear_eth"), ("image", "clear_image")):
        val = getattr(args, field, None)
        clr = bool(getattr(args, clear_attr, False))
        if val is not None and clr:
            raise ValueError(f"Pass either --{field} or --clear-{field}, not both")
        if clr:
            witness_args[field] = None
        elif val is not None:
            witness_args[field] = val.strip()

    if len(witness_args) == 1:
        raise ValueError(
            "Specify at least one profile field to update "
            "(--bio, --bio-file, --poa, --btc/--clear-btc, --eth/--clear-eth, --image/--clear-image)"
        )

    wit = mcp_call("build_profile_witness", witness_args)
    if not wit.get("ok") or not isinstance(wit.get("data"), dict):
        raise RuntimeError(f"build_profile_witness failed: {wit}")
    wdata = wit["data"]
    params = wdata.get("setMetadataParams")
    if not isinstance(params, dict):
        raise RuntimeError(f"build_profile_witness returned invalid setMetadataParams: {wdata}")

    extra_dry_run: Dict[str, Any] = {
        "name": name,
        "cid": wdata.get("cid"),
        "profile_warnings": wdata.get("warnings") or [],
    }
    if wdata.get("publicNotice"):
        extra_dry_run["public_notice"] = wdata["publicNotice"]

    extra_result = {"cid": wdata.get("cid")} if wdata.get("cid") else None
    return _execute_title_action(
        args,
        action="setMetadata",
        params=params,
        label=f"Set Profile ({name})",
        extra_dry_run=extra_dry_run,
        extra_result=extra_result,
    )


def cmd_redeem_coupon(args: argparse.Namespace) -> int:
    """Redeem an owned `*.coupon` domain to claim an available standard root domain (PR #258)."""
    coupon_name = args.coupon.strip().lower()
    target_name = args.target.strip().lower()
    if not coupon_name.endswith(".coupon") or coupon_name == ".coupon":
        raise ValueError(f"Coupon name must be a '*.coupon' subdomain, got {coupon_name!r}")
    if "." in target_name or not target_name:
        raise ValueError(f"Target domain for coupon redemption must be a standard root name, got {target_name!r}")

    alias, wallet = load_wallet(args.wallet)
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_cp = ex.submit(mcp_call, "resolve_domain", {"name": coupon_name})
        f_tg = ex.submit(mcp_call, "resolve_domain", {"name": target_name})
        f_mw = ex.submit(
            mcp_call,
            "build_metadata_witness",
            {"name": target_name, "description": args.description or f"PoA Domains metadata for {target_name}"},
        )
        cp_res = f_cp.result()
        tg_res = f_tg.result()
        mw_res = f_mw.result()

    cp_data = cp_res.get("data") if isinstance(cp_res.get("data"), dict) else {}
    cp_rec = cp_data.get("domain") if isinstance(cp_data.get("domain"), dict) else cp_data
    cp_owner = str(cp_rec.get("owner") or "")
    cp_deed_id = str(cp_rec.get("deedId") or cp_rec.get("id") or "")
    cp_ver = cp_rec.get("version")
    if cp_ver is None:
        cp_ver = cp_rec.get("ownerVersion", 0)
    if not cp_deed_id:
        raise ValueError(f"Coupon '{coupon_name}' could not be resolved on poadomains.link.")
    if cp_owner and cp_owner != wallet["address"]:
        raise ValueError(f"Wallet {alias} ({wallet['address']}) does not own coupon '{coupon_name}' (owner: {cp_owner}).")

    tg_data = tg_res.get("data") if isinstance(tg_res.get("data"), dict) else {}
    tg_rec = tg_data.get("domain") if isinstance(tg_data.get("domain"), dict) else tg_data
    if not mw_res.get("ok") or not isinstance(mw_res.get("data"), dict):
        raise RuntimeError(f"build_metadata_witness failed for {target_name}: {mw_res}")

    params: Dict[str, Any] = {
        "couponName": coupon_name,
        "expectedCouponDeedId": cp_deed_id,
        "expectedCouponVersion": int(cp_ver or 0),
        "targetName": target_name,
        "expectedTargetVersion": int(tg_rec.get("version") or 0),
        "metadata": mw_res["data"],
    }
    tg_deed_id = tg_rec.get("deedId") or tg_rec.get("id")
    if tg_deed_id:
        params["expectedTargetDeedId"] = str(tg_deed_id)

    title_ns = argparse.Namespace(
        wallet=alias,
        action="redeemCoupon",
        params_json=json.dumps(params, ensure_ascii=False),
        dry_run=args.dry_run,
        confirm=args.confirm,
        notify=args.notify,
    )
    return cmd_title(title_ns)


def cmd_cart_validate(args: argparse.Namespace) -> int:
    cart = json.loads(Path(args.file).read_text(encoding="utf-8"))
    caps = fetch_capabilities()
    report = validate_cart_v2(cart, caps)
    print(json.dumps(report, indent=2))
    return 0 if report["valid"] else 2


def cmd_journal_list(args: argparse.Namespace) -> int:
    rows = []
    for f in sorted(journal_dir().glob("*.json"), reverse=True)[:30]:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            rows.append(
                {
                    "entry_id": d.get("entry_id", f.stem),
                    "kind": d.get("kind"),
                    "action": d.get("action"),
                    "status": d.get("status"),
                    "intent_id": d.get("intent_id"),
                    "created_at": d.get("created_at"),
                }
            )
        except Exception:
            pass
    print(json.dumps({"ok": True, "count": len(rows), "entries": rows}, indent=2))
    return 0


def cmd_upload_avatar(args: argparse.Namespace) -> int:
    p = Path(args.file)
    if not p.is_file():
        raise FileNotFoundError(f"Avatar file not found: {p}")
    raw = p.read_bytes()
    if len(raw) > 5 * 1024 * 1024:
        raise ValueError("Avatar exceeds 5 MB limit.")
    ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    if ctype not in ("image/png", "image/jpeg", "image/webp", "image/gif"):
        raise ValueError(f"Unsupported avatar MIME type: {ctype}")
    if args.notify:
        notify_process_started("Upload Avatar", details=f"{p.name} ({len(raw) // 1024} KB)")
    code, out, _ = http_request_json(
        "POST",
        f"{ORIGIN}/v1/media/upload",
        raw_data=raw,
        headers={"Content-Type": ctype},
        timeout=30.0,
    )
    if 200 <= code < 300:
        print(json.dumps({"ok": True, "upload": out}, indent=2))
        if args.notify:
            notify_process_completed("Upload Avatar", summary=str(out.get("url") if isinstance(out, dict) else out))
        return 0
    if args.notify:
        notify_process_failed("Upload Avatar", error_code=str(code or "UPLOAD_ERROR"), reason=str(out))
    print(json.dumps({"ok": False, "http_status": code, "error": redact_secrets(str(out))}, indent=2))
    return 5


def _default_pending_orders_file() -> Optional[Path]:
    cand = Path.home() / ".hermes" / "profiles" / "poaswap" / "cache" / "scratch" / "sell_pending.json"
    return cand if cand.is_file() else None


def _fetch_closed_market_by_name(
    target_names: Optional[List[str]] = None,
    *,
    limit_pages: int = 15,
) -> Tuple[Dict[str, Dict[str, Any]], int, Dict[str, Any]]:
    """Rebuild `name -> latest closed listing` via `/v1/escrow/market?phase=closed` (plus whole-site payout queue stats)."""
    by_name: Dict[str, Dict[str, Any]] = {}
    counts: Dict[str, Any] = {}
    pages = 0
    if target_names and 1 <= len(target_names) <= 8:
        for nm in target_names:
            code, data = rest_request("GET", "/v1/escrow/market", query={"phase": "closed", "name": nm, "limit": "5"})
            pages += 1
            if code != 200 or not isinstance(data, dict):
                continue
            counts = data.get("counts") or counts
            for it in data.get("items") or []:
                if not isinstance(it, dict) or it.get("name") != nm:
                    continue
                prev = by_name.get(nm)
                if prev is None or int(it.get("closes") or 0) >= int(prev.get("closes") or 0):
                    by_name[nm] = it
        return by_name, pages, counts

    cursor: Optional[str] = None
    want_set = set(target_names or [])
    site_settling_auction = 0
    site_settling_fixed = 0
    site_complete = 0
    site_oldest_settling_ms = 0
    for _ in range(max(1, int(limit_pages))):
        q: Dict[str, str] = {"phase": "closed", "limit": "100"}
        if cursor:
            q["cursor"] = cursor
        code, data = rest_request("GET", "/v1/escrow/market", query=q)
        pages += 1
        if code != 200 or not isinstance(data, dict):
            break
        counts = dict(data.get("counts") or counts)
        for it in data.get("items") or []:
            if not isinstance(it, dict):
                continue
            st_u = str(it.get("status") or "").upper()
            kind_l = str(it.get("kind") or "").lower()
            if st_u == "SETTLING":
                if kind_l == "auction":
                    site_settling_auction += 1
                elif kind_l == "fixed":
                    site_settling_fixed += 1
                ts_ms = int(it.get("closes") or it.get("createdAt") or 0)
                if ts_ms > 0 and (site_oldest_settling_ms == 0 or ts_ms < site_oldest_settling_ms):
                    site_oldest_settling_ms = ts_ms
            elif st_u == "COMPLETE":
                site_complete += 1
            nm = str(it.get("name") or "").strip()
            if not nm:
                continue
            if want_set and nm not in want_set:
                continue
            prev = by_name.get(nm)
            if prev is None or int(it.get("closes") or 0) >= int(prev.get("closes") or 0):
                by_name[nm] = it
        cursor = data.get("nextCursor")
        if not cursor:
            break
    counts["_site_settling_auction"] = site_settling_auction
    counts["_site_settling_fixed"] = site_settling_fixed
    counts["_site_settling_total"] = site_settling_auction + site_settling_fixed
    counts["_site_complete"] = site_complete
    counts["_site_oldest_settling_ms"] = site_oldest_settling_ms
    return by_name, pages, counts


def cmd_reconcile_orders(args: argparse.Namespace) -> int:
    """
    Reconcile bought/pending domain orders against live `/v1/escrow/market?phase=closed`
    and `/v1/escrow/capabilities`. Distinguishes `SETTLING / PAYING (autoSettle: true)`
    from legacy manual `settle` / `TITLE_PENDING`, rebuilds `name -> listing id`, and
    surfaces drained buyer escrow balances — ZERO unapproved spends.
    """
    from poa_notify import send_inline

    names_raw = str(getattr(args, "names", None) or "").strip()
    pend_arg = getattr(args, "pending_file", None)
    pend_path: Optional[Path] = Path(pend_arg).expanduser() if pend_arg else None
    if not names_raw and pend_path is None:
        pend_path = _default_pending_orders_file()

    pend_data: Dict[str, Any] = {}
    target_names: List[str] = []
    if names_raw:
        target_names = sorted({n.strip().lower() for n in names_raw.split(",") if n.strip()})
    elif pend_path and pend_path.is_file():
        loaded = json.loads(pend_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            pend_data = loaded
            target_names = sorted(str(k).strip().lower() for k in loaded.keys() if str(k).strip())

    ec = fetch_escrow_capabilities()
    closed_map, pages, counts = _fetch_closed_market_by_name(
        target_names or None,
        limit_pages=int(getattr(args, "limit_pages", 15) or 15),
    )

    settling_auto: List[Dict[str, Any]] = []
    needs_manual_settle: List[Dict[str, Any]] = []
    complete_items: List[Dict[str, Any]] = []
    cancelled_items: List[Dict[str, Any]] = []
    unbought_items: List[Dict[str, Any]] = []
    name_to_id: Dict[str, str] = {}
    buyer_needed_micros: Dict[str, int] = {}

    for nm in target_names:
        meta = pend_data.get(nm) if isinstance(pend_data.get(nm), dict) else {}
        it = closed_map.get(nm)
        if not it:
            buyer_a = str(meta.get("buyer") or "")
            price_s = str(meta.get("price") or "0")
            try:
                pm = parse_poa_to_micros(price_s, allow_zero=True)
            except Exception:
                pm = 0
            if buyer_a and pm > 0:
                buyer_needed_micros[buyer_a] = buyer_needed_micros.get(buyer_a, 0) + pm
            elif pm > 0:
                buyer_needed_micros["_default"] = buyer_needed_micros.get("_default", 0) + pm
            unbought_items.append({"name": nm, "stage": meta.get("stage"), "price": price_s, "buyer": buyer_a or None})
            continue
        lid = str(it.get("id") or "")
        if lid:
            name_to_id[nm] = lid
        st = str(it.get("status") or "").upper()
        settle_st = str(it.get("settlement") or "").upper()
        auto_s = bool(it.get("autoSettle"))
        row = {
            "name": nm,
            "id": lid,
            "status": st,
            "settlement": settle_st or None,
            "autoSettle": auto_s,
            "price": it.get("price"),
            "seller": it.get("seller"),
            "buyer": (it.get("high") or {}).get("payer") if isinstance(it.get("high"), dict) else None,
        }
        if st == "COMPLETE":
            complete_items.append(row)
        elif st == "CANCELLED":
            cancelled_items.append(row)
        elif st == "SETTLING" and auto_s and settle_st != "TITLE_PENDING":
            settling_auto.append(row)
        elif st == "SETTLING" and (not auto_s or settle_st == "TITLE_PENDING"):
            needs_manual_settle.append(row)
        else:
            settling_auto.append(row)

    # Optionally save recovered listing IDs back into pending file (with timestamped backup)
    ids_saved = 0
    if getattr(args, "save_ids", False) and pend_path and pend_path.is_file() and pend_data and name_to_id:
        bak = pend_path.with_name(f"{pend_path.name}.bak.{int(time.time())}")
        bak.write_text(json.dumps(pend_data, indent=2) + "\n", encoding="utf-8")
        for nm, lid in name_to_id.items():
            entry = pend_data.get(nm)
            if not isinstance(entry, dict):
                continue
            it = closed_map[nm]
            if entry.get("id") != lid or entry.get("listing_status") != it.get("status") or entry.get("settlement") != it.get("settlement"):
                entry["id"] = lid
                entry["listing_status"] = it.get("status")
                entry["settlement"] = it.get("settlement")
                entry["autoSettle"] = bool(it.get("autoSettle"))
                ids_saved += 1
        tmp = pend_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(pend_data) + "\n", encoding="utf-8")
        os.replace(tmp, pend_path)

    # Check live escrow balances for any buyer wallets with unbought items (best-effort)
    shortfalls: List[str] = []
    for nm, v in pend_data.items():
        if isinstance(v, dict) and str(v.get("stage")) == "1b" and v.get("buyer"):
            b_alias = str(v["buyer"])
            if b_alias not in buyer_needed_micros and unbought_items:
                buyer_needed_micros[b_alias] = sum(
                    parse_poa_to_micros(str(u.get("price") or "0"), allow_zero=True) for u in unbought_items
                )
            break
    def _load_wallet_any(alias: str) -> Optional[Dict[str, Any]]:
        try:
            _, wdoc = load_wallet(alias)
            return wdoc
        except Exception:
            pass
        fallback = Path.home() / ".poaswap" / "wallets" / f"{alias}.json"
        if fallback.is_file():
            try:
                raw = json.loads(fallback.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("address") and (raw.get("privkey") or raw.get("privkey_b58")):
                    if "privkey" not in raw:
                        raw["privkey"] = raw["privkey_b58"]
                    return raw
            except Exception:
                pass
        return None

    buyer_balances: Dict[str, str] = {}
    buyer_native_balances: Dict[str, str] = {}
    needs_escrow_deposit: List[str] = []
    for b_alias, need_m in buyer_needed_micros.items():
        if b_alias.startswith("_"):
            continue
        try:
            wdoc = _load_wallet_any(b_alias)
            if not wdoc:
                continue
            summ = fetch_escrow_summary(wdoc, ec)
            if not summ.get("ok"):
                continue
            avail = str(summ.get("available_poa") or "0")
            avail_m = int(summ.get("available_micros") or parse_poa_to_micros(avail, allow_zero=True))
            buyer_balances[b_alias] = avail
            nat_s = ""
            nat_m = 0
            try:
                nat_st = fetch_address_state(wdoc["address"])
                if isinstance(nat_st, dict) and nat_st.get("ok"):
                    nat_s = str(nat_st.get("effective_spendable_poa") or nat_st.get("balance") or "0")
                    nat_m = int(nat_st.get("effective_spendable_micros") or parse_poa_to_micros(nat_s, allow_zero=True))
                    buyer_native_balances[b_alias] = nat_s
            except Exception:
                pass
            if avail_m < need_m:
                gap_m = need_m - avail_m
                nat_note = ""
                if nat_m >= gap_m and nat_s:
                    needs_escrow_deposit.append(b_alias)
                    nat_note = f" · {format_poa_human(nat_s)} POA in native wallet (needs escrow deposit, NOT transfer!)"
                elif nat_s and nat_m > 0:
                    nat_note = f" · {format_poa_human(nat_s)} POA native"
                shortfalls.append(
                    f"{b_alias} has {format_poa_human(avail)} POA in escrow vs ~{format_poa_human(format_micros_to_poa(need_m))} needed "
                    f"(short ~{format_poa_human(format_micros_to_poa(gap_m))} POA){nat_note}"
                )
        except Exception:
            pass

    site_settling_auction = int(counts.get("_site_settling_auction") or 0)
    site_settling_fixed = int(counts.get("_site_settling_fixed") or 0)
    site_settling_total = int(counts.get("_site_settling_total") or 0)
    site_oldest_ms = int(counts.get("_site_oldest_settling_ms") or 0)
    site_oldest_age_s = max(0, int(time.time() - (site_oldest_ms / 1000.0))) if site_oldest_ms > 0 else 0

    held = bool(ec.get("held"))
    hold_reason = str(ec.get("holdReason") or "") if held else ""
    instant = bool(ec.get("instantSettlement"))
    if not target_names:
        card_lines = [
            f"🔎 Domain Order Reconcile — {'⏳ On Hold' if held else '🟢 Live'}",
            f"• Auto-settlement: {'ON' if instant else 'OFF'} · Closed feed: {counts.get('closed', len(closed_map))} entries",
            "• No pending orders list provided or found.",
        ]
    else:
        card_lines = [
            f"🔎 Domain Order Reconcile ({len(target_names)} names · {'⏳ Checkout On Hold' if held else '🟢 Live'})",
            f"• Settling automatically (autoSettle=true): {len(settling_auto)} — DO NOT run manual settle",
            f"• Needs manual settle/repair: {len(needs_manual_settle)} · Complete: {len(complete_items)} · Unbought: {len(unbought_items)}",
        ]
        if cancelled_items:
            card_lines.append(f"• Cancelled: {len(cancelled_items)}")
        if site_settling_total > 0:
            age_txt = f" · oldest ~{format_duration_short(site_oldest_age_s)} ago" if site_oldest_age_s > 0 else ""
            card_lines.append(
                f"• Site payout queue: {site_settling_total} settling ({site_settling_auction} auction + {site_settling_fixed} fixed){age_txt}"
            )
            card_lines.append("• Engine runs 1 payout tx at a time until FINAL — wait for queue to drain.")
        if held and hold_reason:
            card_lines.append(f"• Why waiting: {hold_reason[:120]}")
        for sf in shortfalls[:2]:
            card_lines.append(f"• Escrow gap: {sf}")
        if ids_saved:
            card_lines.append(f"• Saved {ids_saved} recovered listing ID(s) to {pend_path.name if pend_path else 'file'}")
    card = "\n".join(card_lines)

    if getattr(args, "notify", False):
        from poa_notify import INLINE_PRESETS

        send_inline(card, INLINE_PRESETS["reconcile-orders"])

    if getattr(args, "card", False):
        print(card)
        return 0

    print(
        json.dumps(
            {
                "ok": True,
                "instantSettlement": instant,
                "held": held,
                "holdReason": hold_reason or None,
                "pages_scanned": pages,
                "counts": counts,
                "total_names": len(target_names),
                "settling_auto_count": len(settling_auto),
                "needs_manual_settle_count": len(needs_manual_settle),
                "complete_count": len(complete_items),
                "cancelled_count": len(cancelled_items),
                "unbought_count": len(unbought_items),
                "site_settling_auction": site_settling_auction,
                "site_settling_fixed": site_settling_fixed,
                "site_settling_total": site_settling_total,
                "site_oldest_settling_age_s": site_oldest_age_s,
                "ids_saved": ids_saved,
                "buyer_balances": buyer_balances,
                "buyer_native_balances": buyer_native_balances,
                "needs_escrow_deposit": needs_escrow_deposit,
                "shortfalls": shortfalls,
                "needs_manual_settle": needs_manual_settle[:50],
                "name_to_id_count": len(name_to_id),
                "name_to_id": name_to_id if len(name_to_id) <= 200 else {},
                "telegram_card": card,
            },
            indent=2,
        )
    )
    return 0


def cmd_site_check(args: argparse.Namespace) -> int:
    """Read-only smoke check across all key poadomains.link endpoints."""
    from poa_notify import INLINE_PRESETS, send_inline

    probe_name = str(getattr(args, "name", None) or "abcs").strip().lower()
    checks = [
        ("capabilities", "GET", "/v1/capabilities", None),
        ("escrow", "GET", "/v1/escrow/capabilities", None),
        ("market_live", "GET", "/v1/escrow/market", {"phase": "live", "limit": "1"}),
        ("market_queued", "GET", "/v1/escrow/market", {"phase": "queued", "limit": "1"}),
        ("market_closed", "GET", "/v1/escrow/market", {"phase": "closed", "limit": "1"}),
        ("subnames", "GET", "/v1/escrow/subnames", None),
        ("activity", "GET", "/v1/activity", {"limit": "1"}),
        ("stats", "GET", "/v1/stats", None),
        ("prize_pools", "GET", "/v1/prize-pools", None),
        ("time", "GET", "/v1/time", None),
        ("terms", "GET", "/v1/terms", None),
    ]
    results: Dict[str, Dict[str, Any]] = {}

    def _run_one(item):
        key, method, path, query = item
        code, body = rest_request(method, path, query=query, timeout=10)
        return key, {"ok": code == 200 and isinstance(body, dict), "http": code, "body": body if isinstance(body, dict) else None}

    with ThreadPoolExecutor(max_workers=6) as ex:
        for k, res in ex.map(_run_one, checks):
            results[k] = res
    res_dom = mcp_call("resolve_domain", {"name": probe_name}, timeout=10)
    results["resolve"] = {"ok": bool(res_dom.get("ok")), "http": 200 if res_dom.get("ok") else 0, "body": None}

    ec_body = (results.get("escrow") or {}).get("body") or {}
    held = bool(ec_body.get("held"))
    instant = bool(ec_body.get("instantSettlement"))
    ok_cnt = sum(1 for v in results.values() if v.get("ok"))
    tot_cnt = len(results)
    lines = [
        f"🩺 poadomains.link Site Check — {ok_cnt}/{tot_cnt} endpoints OK",
        f"• Checkout: {'⏳ Held (upstream explorer)' if held else '🟢 Ready'} · Auto-settle: {'ON' if instant else 'OFF'}",
        "• Read checks: " + " ".join(f"{'✅' if v['ok'] else '❌'}{k}" for k, v in results.items()),
    ]
    mkt_c = ((results.get("market_live") or {}).get("body") or {}).get("counts") or {}
    if mkt_c:
        lines.append(f"• Market: {mkt_c.get('live', 0)} live · {mkt_c.get('queued', 0)} queued · {mkt_c.get('fixed', 0)} fixed · {mkt_c.get('closed', 0)} closed")
    card = "\n".join(lines)
    if getattr(args, "notify", False):
        send_inline(card, INLINE_PRESETS["reconcile-orders"])
    if getattr(args, "card", False):
        print(card)
        return 0 if ok_cnt == tot_cnt else 2
    print(
        json.dumps(
            {
                "ok": ok_cnt == tot_cnt,
                "ok_count": ok_cnt,
                "total": tot_cnt,
                "held": held,
                "instantSettlement": instant,
                "endpoints": {k: {"ok": v["ok"], "http": v["http"]} for k, v in results.items()},
                "telegram_card": card,
            },
            indent=2,
        )
    )
    return 0 if ok_cnt == tot_cnt else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="poadomains.link Agent Operator CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Live registry capabilities, escrow status & active job ETA")
    p_st.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_pf = sub.add_parser("portfolio", help="Unified Native + Escrow balances across ALL vaulted wallets")
    p_pf.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_chk = sub.add_parser("check", help="Check domain availability, emoji conflicts & quote")
    p_chk.add_argument("--name", required=True)
    p_chk.add_argument("--action", default="announceAuction")

    p_prof = sub.add_parser("profile", help="Get public domain profile")
    p_prof.add_argument("--name", required=True)

    p_own = sub.add_parser("owner", help="Get owner profile, primary name & held domains")
    p_own.add_argument("--query", default=None, help="poa1 address or domain name")
    p_own.add_argument("--wallet", default=None, help="Vault wallet alias if --query omitted")
    p_own.add_argument("--all", action="store_true", help="Check ALL vaulted wallets in parallel")
    p_own.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_mkt = sub.add_parser("market", help="List filtered compact POA auctions & fixed-price listings")
    p_mkt.add_argument("--phase", default="live", choices=["live", "queued", "closed", "all"])
    p_mkt.add_argument("--kind", default="all", choices=["auction", "fixed", "all"])
    p_mkt.add_argument("--name", default=None)
    p_mkt.add_argument("--max-price", default=None, help="Filter minimumNextBid/price <= POA")
    p_mkt.add_argument("--limit", type=int, default=25)
    p_mkt.add_argument("--raw", action="store_true", help="Dump full raw /v1/escrow/market JSON")
    p_mkt.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_sub = sub.add_parser("subnames", help="List subdomain mint listings (PR #226/#231: parentDeedId & ownerVersion)")
    p_sub.add_argument("--parent", default=None, help="Optional root domain filter (omit to list all)")
    p_sub.add_argument("--open-only", action="store_true", help="Only show currently OPEN listings")
    p_sub.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_act = sub.add_parser("activity", help="Poll public /v1/activity feed (PR #230)")
    p_act.add_argument("--category", default="all", choices=["all", "domain", "market", "other"])
    p_act.add_argument("--sort", default="newest", choices=["newest", "oldest", "amount-desc", "amount-asc", "name-asc"])
    p_act.add_argument("--q", default=None, help="Optional search query filter")
    p_act.add_argument("--limit", type=int, default=20)
    p_act.add_argument("--since-ms", type=int, default=None)
    p_act.add_argument("--since-seq", type=int, default=None)
    p_act.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_rcpt = sub.add_parser("receipt", help="Poll receipt by intentId")
    p_rcpt.add_argument("--id", dest="intent_id", required=True)

    p_acc = sub.add_parser("escrow-account", help="Read signed escrow POA balance, holds & refunds")
    p_acc.add_argument("--wallet", default=None)
    p_acc.add_argument("--all", action="store_true", help="Check ALL vaulted wallets in parallel")
    p_acc.add_argument("--card", action="store_true", help="Print only the clean formatted Telegram card")

    p_terms = sub.add_parser("agree-terms", help="Sign & submit poadomains.link Terms (dry-run + confirm)")
    p_terms.add_argument("--wallet", default=None)
    p_terms.add_argument("--dry-run", action="store_true")
    p_terms.add_argument("--confirm", default=None)
    p_terms.add_argument("--notify", action="store_true")

    p_esc = sub.add_parser("escrow-cmd", help="Sign & submit any POA escrow command (dry-run + confirm)")
    p_esc.add_argument("--wallet", default=None)
    p_esc.add_argument("--action", required=True, choices=sorted(ALL_ESCROW_ACTIONS))
    p_esc.add_argument("--params-json", default="{}")
    p_esc.add_argument("--idempotency-key", default=None)
    p_esc.add_argument("--wait-hold", type=int, default=0, help="Seconds to idempotently retry exact bytes if held")
    p_esc.add_argument("--dry-run", action="store_true")
    p_esc.add_argument("--no-stage", action="store_true", help="Mint confirm token without staging a Telegram approval card (for automated scripts)")
    p_esc.add_argument("--confirm", default=None)
    p_esc.add_argument("--notify", action="store_true")

    p_bn = sub.add_parser("buy-new", help="Mint available new domain from credited escrow POA")
    p_bn.add_argument("--wallet", default=None)
    p_bn.add_argument("--name", required=True)
    p_bn.add_argument("--description", default="")
    p_bn.add_argument("--nonce", type=int, default=None, help="Optional explicit registry nonce override")
    p_bn.add_argument("--wait-hold", type=int, default=0, help="Seconds to idempotently retry exact bytes if held")
    p_bn.add_argument("--dry-run", action="store_true")
    p_bn.add_argument("--confirm", default=None)
    p_bn.add_argument("--notify", action="store_true")

    p_bs = sub.add_parser("buy-sub", help="Mint permanent subdomain (label.parent) under an open subname listing (PR #231)")
    p_bs.add_argument("--wallet", default=None)
    p_bs.add_argument("--name", required=True, help="Full subdomain name, e.g. label.parent")
    p_bs.add_argument("--listing", default=None, help="Optional explicit 64-hex listing id (auto-resolved if omitted)")
    p_bs.add_argument("--price", default=None, help="Optional explicit POA price (auto-resolved from listing if omitted)")
    p_bs.add_argument("--description", default="")
    p_bs.add_argument("--nonce", type=int, default=None)
    p_bs.add_argument("--wait-hold", type=int, default=0, help="Seconds to idempotently retry exact bytes if held")
    p_bs.add_argument("--dry-run", action="store_true")
    p_bs.add_argument("--confirm", default=None)
    p_bs.add_argument("--notify", action="store_true")

    p_sc = sub.add_parser("sign-command", help="Verify & sign an exact pasted escrow command JSON (optional --submit)")
    p_sc.add_argument("--wallet", default=None, help="Optional wallet alias (auto-matched from command.actor if omitted)")
    p_sc.add_argument("--json", dest="json_str", default=None, help="Raw JSON string of command or {command:...}")
    p_sc.add_argument("--file", default=None, help="Path to JSON file containing command")
    p_sc.add_argument("--submit", action="store_true", help="Also POST signed packet to /v1/escrow/* (confirm-gated)")
    p_sc.add_argument("--wait-hold", type=int, default=0, help="Seconds to idempotently retry exact bytes if held")
    p_sc.add_argument("--dry-run", action="store_true")
    p_sc.add_argument("--confirm", default=None)
    p_sc.add_argument("--notify", action="store_true")

    p_rp = sub.add_parser("reprice", help="Cancel existing open listing & relist at a new price (>= 100 POA)")
    p_rp.add_argument("--wallet", default=None)
    p_rp.add_argument("--name", required=True, help="Owned domain/subdomain (kind=fixed) or root parent (kind=sub)")
    p_rp.add_argument("--price", required=True, help="New POA price (>= 100.000000)")
    p_rp.add_argument("--kind", default="fixed", choices=["fixed", "sub"])
    p_rp.add_argument("--wait-hold", type=int, default=0, help="Seconds to idempotently retry exact bytes if held")
    p_rp.add_argument("--dry-run", action="store_true")
    p_rp.add_argument("--confirm", default=None)
    p_rp.add_argument("--notify", action="store_true")

    p_ti = sub.add_parser("title", help="Preflight & submit title/profile/primary-name/coupon action")
    p_ti.add_argument("--wallet", default=None)
    p_ti.add_argument("--action", required=True, choices=sorted(TITLE_ACTIONS))
    p_ti_params = p_ti.add_mutually_exclusive_group(required=True)
    p_ti_params.add_argument("--params-json", default=None, help="Inline JSON object of action params")
    p_ti_params.add_argument("--params-file", default=None, help="Path to UTF-8 JSON file of params, or '-' for stdin")
    p_ti.add_argument("--dry-run", action="store_true")
    p_ti.add_argument("--confirm", default=None)
    p_ti.add_argument("--notify", action="store_true")

    p_sp = sub.add_parser("set-profile", help="Build profile witness via MCP, preflight & submit setMetadata")
    p_sp.add_argument("--wallet", default=None)
    p_sp.add_argument("--name", required=True, help="Owned domain or subdomain, e.g. alpha or sub.alpha")
    p_sp_bio = p_sp.add_mutually_exclusive_group()
    p_sp_bio.add_argument("--bio", default=None, help="Inline MDX/text bio (CRLF normalized to LF; tabs rejected)")
    p_sp_bio.add_argument(
        "--bio-file",
        default=None,
        help="Path to UTF-8 MDX/text bio file or '-' for stdin (CRLF->LF, strips single trailing EOF newline)",
    )
    p_sp.add_argument("--poa", default=None, help="Profile POA address (omitted preserves existing)")
    p_sp_btc = p_sp.add_mutually_exclusive_group()
    p_sp_btc.add_argument("--btc", default=None, help="Profile BTC address")
    p_sp_btc.add_argument("--clear-btc", action="store_true", help="Clear existing BTC address")
    p_sp_eth = p_sp.add_mutually_exclusive_group()
    p_sp_eth.add_argument("--eth", default=None, help="Profile ETH address")
    p_sp_eth.add_argument("--clear-eth", action="store_true", help="Clear existing ETH address")
    p_sp_img = p_sp.add_mutually_exclusive_group()
    p_sp_img.add_argument("--image", default=None, help="Profile avatar image URL or CID")
    p_sp_img.add_argument("--clear-image", action="store_true", help="Clear existing profile avatar image")
    p_sp.add_argument("--dry-run", action="store_true")
    p_sp.add_argument("--confirm", default=None)
    p_sp.add_argument("--notify", action="store_true")

    p_rc = sub.add_parser("redeem-coupon", help="Redeem an owned *.coupon to claim an available standard root domain")
    p_rc.add_argument("--wallet", default=None)
    p_rc.add_argument("--coupon", required=True, help="Owned coupon subdomain, e.g. alpha.coupon")
    p_rc.add_argument("--target", required=True, help="Available standard root domain to claim")
    p_rc.add_argument("--description", default="")
    p_rc.add_argument("--dry-run", action="store_true")
    p_rc.add_argument("--confirm", default=None)
    p_rc.add_argument("--notify", action="store_true")

    p_cv = sub.add_parser("cart-validate", help="Validate an Agent Cart Handoff v2 JSON file")
    p_cv.add_argument("--file", required=True)

    p_av = sub.add_parser("upload-avatar", help="Upload PNG/JPG/WebP/GIF avatar <= 5MB")
    p_av.add_argument("--file", required=True)
    p_av.add_argument("--notify", action="store_true")

    sub.add_parser("journal-list", help="List recent durably journaled signed packets")

    p_rec = sub.add_parser("reconcile-orders", help="Reconcile pending domain orders against closed feed & autoSettle state")
    p_rec.add_argument("--names", default=None, help="Comma-separated domain names")
    p_rec.add_argument("--pending-file", default=None, help="Path to JSON map of pending domain orders")
    p_rec.add_argument("--limit-pages", type=int, default=15, help="Max closed-feed pages to scan (100/page)")
    p_rec.add_argument("--save-ids", action="store_true", help="Write recovered listing ids back to --pending-file (with backup)")
    p_rec.add_argument("--card", action="store_true")
    p_rec.add_argument("--notify", action="store_true")

    p_sc_chk = sub.add_parser("site-check", help="Read-only smoke check across all key poadomains.link endpoints")
    p_sc_chk.add_argument("--name", default="abcs", help="Domain name to probe with resolve_domain")
    p_sc_chk.add_argument("--card", action="store_true")
    p_sc_chk.add_argument("--notify", action="store_true")

    args = parser.parse_args()
    dispatch = {
        "status": cmd_status,
        "portfolio": cmd_portfolio,
        "check": cmd_check,
        "profile": cmd_profile,
        "owner": cmd_owner,
        "market": cmd_market,
        "subnames": cmd_subnames,
        "activity": cmd_activity,
        "receipt": cmd_receipt,
        "escrow-account": cmd_escrow_account,
        "agree-terms": cmd_agree_terms,
        "escrow-cmd": cmd_escrow_cmd,
        "buy-new": cmd_buy_new,
        "buy-sub": cmd_buy_sub,
        "sign-command": cmd_sign_command,
        "reprice": cmd_reprice,
        "title": cmd_title,
        "set-profile": cmd_set_profile,
        "redeem-coupon": cmd_redeem_coupon,
        "cart-validate": cmd_cart_validate,
        "upload-avatar": cmd_upload_avatar,
        "journal-list": cmd_journal_list,
        "reconcile-orders": cmd_reconcile_orders,
        "site-check": cmd_site_check,
    }
    try:
        return dispatch[args.cmd](args)
    except EscrowProtocolDriftError as e:
        print(
            json.dumps(
                {
                    "ok": False,
                    "code": e.code,
                    "retryable": False,
                    "retryable_by_wait": False,
                    "error": redact_secrets(str(e)),
                    "pin_drift": e.drift,
                },
                indent=2,
            )
        )
        return 2
    except (CryptoError, ValueError, RuntimeError, FileNotFoundError) as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
