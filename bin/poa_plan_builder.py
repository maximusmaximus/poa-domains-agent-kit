#!/usr/bin/env python3
"""
poa_plan_builder.py — Complex Buy/Sell & Task Planner powered strictly by Uncensored Venice Models.

Model Policy (HARD ALLOWLIST — zero censored models ever permitted):
- Heavy Complex Buy/Sell & Task Planner: `abliteration-abliterated-model-large-v2`
- Primary / Interactive Fallback:        `deepseek-v4-1-flash-1017-uncensored`
- Hardware TEE E2EE Uncensored Option:   `e2ee-deepseek-v4-1-flash-1017-abliterated`
- Fast Bulk Sweep Worker:                `glm-5-3-flash-uncensored`

Safety Guarantees:
- Private keys NEVER enter LLM prompts (only public poa1 addresses, balances, quotes, and market data).
- Every planned step's POA cost is independently summed in integer micros and checked against `--max-poa`.
- Plans are persisted to `~/.poa-domains/plans/<plan_id>.json` with an HMAC `confirm_token`.
- Emits Telegram Process Started -> Plan Verification Card + Buttons -> Step Progress -> Completed/Failed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import (
    format_micros_to_poa,
    parse_poa_to_micros,
    redact_secrets,
)
from poa_domains_cli import fetch_capabilities, fetch_escrow_capabilities, mcp_call, rest_request
from poa_http import format_poa_human, http_request_json, short_id
from poa_keys import fetch_address_state, load_wallet
from poa_notify import (
    notify_process_completed,
    notify_process_failed,
    notify_process_started,
    send_preset,
)
from poa_tx_guard import load_watch_queue

VENICE_BASE_URL = os.environ.get("VENICE_BASE_URL", "https://api.venice.ai/api/v1").rstrip("/")
DEFAULT_PLANNER_MODEL = "abliteration-abliterated-model-large-v2"
DEFAULT_SWEEP_MODEL = "glm-5-3-flash-uncensored"

UNCENSORED_MODEL_ALLOWLIST = frozenset(
    {
        "abliteration-abliterated-model-large-v2",
        "abliteration-abliterated-model-large-flash",
        "deepseek-v4-1-flash-1017-uncensored",
        "deepseek-v4-1-flash-uncensored",
        "e2ee-deepseek-v4-1-flash-1017-abliterated",
        "glm-5-3-flash-uncensored",
        "olafangensan-glm-4.7-flash-heretic",
        "venice-uncensored-1-2",
    }
)


def plans_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "plans"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def assert_uncensored_model(model_id: str) -> str:
    m = (model_id or "").strip()
    if m not in UNCENSORED_MODEL_ALLOWLIST:
        raise ValueError(
            f"CENSORED_MODEL_BLOCKED: '{m}' is not in the verified uncensored Venice allowlist: "
            f"{sorted(UNCENSORED_MODEL_ALLOWLIST)}"
        )
    return m


def _resolve_venice_key() -> str:
    if os.environ.get("VENICE_API_KEY"):
        return os.environ["VENICE_API_KEY"].strip()
    for p in (
        Path.home() / ".hermes" / "profiles" / "poa-domains" / ".env",
        Path.home() / ".poa-domains" / ".env",
    ):
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith("VENICE_API_KEY="):
                    return s.split("=", 1)[1].strip().strip("'\"")
    raise RuntimeError("VENICE_API_KEY not found in environment or ~/.hermes/profiles/poa-domains/.env")


def call_venice_json(model: str, system_prompt: str, user_payload: Dict[str, Any], max_tokens: int = 4096) -> Dict[str, Any]:
    assert_uncensored_model(model)
    api_key = _resolve_venice_key()
    req_body = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
    }
    code, data, _ = http_request_json(
        "POST",
        f"{VENICE_BASE_URL}/chat/completions",
        body=req_body,
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=90.0,
    )
    if code != 200 or not isinstance(data, dict) or "choices" not in data:
        raise RuntimeError(f"Venice planner error (HTTP {code}): {redact_secrets(str(data)[:300])}")
    content = data["choices"][0]["message"]["content"]
    # Strip optional code fences if model wrapped JSON
    cleaned = content.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[1].rsplit("```", 1)[0].strip()
    return json.loads(cleaned)


def validate_plan_caps(plan: Dict[str, Any], max_poa_micros: int) -> Dict[str, Any]:
    """
    Independently verify every step's POA debit in exact integer micros.
    Refuses any plan whose total exceeds `max_poa_micros` or uses invalid amounts.
    """
    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("PLAN_INVALID: Planner produced zero steps.")
    total_micros = 0
    normalized_steps = []
    for i, st in enumerate(steps, start=1):
        if not isinstance(st, dict):
            raise ValueError(f"PLAN_INVALID: Step {i} is not an object")
        amt_str = str(st.get("estimated_poa", "0.000000"))
        micros = parse_poa_to_micros(amt_str, allow_zero=True)
        total_micros += micros
        normalized_steps.append(
            {
                "step": i,
                "kind": str(st.get("kind", "unknown")),
                "command_hint": str(st.get("command_hint", "")),
                "target": str(st.get("target", "")),
                "estimated_poa": format_micros_to_poa(micros),
                "estimated_micros": micros,
                "depends_on": st.get("depends_on") or [],
                "rationale": str(st.get("rationale", "")),
                "status": "pending",
            }
        )
    if total_micros > max_poa_micros:
        raise ValueError(
            f"PLAN_CAP_EXCEEDED: Plan requires {format_micros_to_poa(total_micros)} POA, "
            f"exceeding approved cap {format_micros_to_poa(max_poa_micros)} POA."
        )
    return {
        "title": str(plan.get("title") or "PoA Domains Execution Plan"),
        "summary": str(plan.get("summary") or ""),
        "risks": plan.get("risks") if isinstance(plan.get("risks"), list) else [],
        "total_poa": format_micros_to_poa(total_micros),
        "total_micros": total_micros,
        "max_cap_poa": format_micros_to_poa(max_poa_micros),
        "max_cap_micros": max_poa_micros,
        "steps": normalized_steps,
    }


PLANNER_SYSTEM_PROMPT = """You are the PoA Domains Strategy & Execution Planner for poadomains.link and Proof of Agent (poa-mainnet-1).
Given the user's goal, live escrow/registry status, live market snapshot, candidate domain quotes, and public wallet balance, output STRICT JSON ONLY with this schema:
{
  "title": "short plan title",
  "summary": "2-sentence plain summary of strategy & fee breakdown",
  "risks": ["concise operational risk or constraint"],
  "steps": [
    {
      "kind": "wallet_generate | native_transfer | escrow_intent | escrow_detect | buy_new | escrow_buy | escrow_bid | escrow_list | escrow_open | escrow_list_sub | escrow_withdraw | title_setPrimaryName | title_setMetadata | title_transfer",
      "target": "domain name, auction id, or poa1 address",
      "estimated_poa": "100.000000",
      "depends_on": [],
      "command_hint": "exact CLI action summary (never include private keys)",
      "rationale": "why this step is ordered here"
    }
  ]
}
Protocol facts you MUST obey:
- New common domain = 100.000000 POA; premium single-emoji domain = 1000.000000 POA; 0 renewal fee forever.
- Minimum listing/auction reserve/subname price = 100.000000 POA.
- Protocol fee = 2.5% (250 bps) deducted from seller proceeds; 0% extra buyer fee.
- Escrow deposit MUST be funded on-chain from the EXACT SAME poa1 address that signs `intent`, with memo `poadomains:<intent>`, then `detect`.
- Dual-clock settlement: on-chain balance snapshots lag up to 30m (`checkpoint_lag_seconds=1800`), whereas peer finality (`K=5`) completes in minutes and is already sufficient for escrow `detect`. Budget against `effective_spendable_poa` (which includes open-window peer-final inflows and subtracts pending/unseen outflows).
- For large native transfers (`>= 5000 POA`) to a new or critical address, recommend a `0.1 POA` probe transfer first in `risks` or as an optional step 0.
- Never exceed `max_poa_cap`. If the goal cannot fit under the cap, drop lower-priority items and explain in `risks`.
- Never include private keys or fake confirm tokens.
"""


def cmd_build(args: argparse.Namespace) -> int:
    model = assert_uncensored_model(args.model or DEFAULT_PLANNER_MODEL)
    alias, wallet = load_wallet(args.wallet)
    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=True)
    plan_id = f"plan_{secrets.token_hex(6)}"

    if args.notify:
        notify_process_started(
            "Complex Buy/Sell Plan Builder",
            process_id=plan_id,
            model=model,
            wallet=f"{alias} ({wallet['address'][:14]}...)",
            details=f"Cap {format_micros_to_poa(cap_micros)} POA · {args.goal[:120]}",
        )

    try:
        cand_names = [n.strip() for n in args.names.split(",") if n.strip()][:20] if args.names else []
        with ThreadPoolExecutor(max_workers=8) as ex:
            f_caps = ex.submit(fetch_capabilities)
            f_ec = ex.submit(fetch_escrow_capabilities)
            f_mkt = ex.submit(rest_request, "GET", "/v1/escrow/market")
            f_bal = ex.submit(fetch_address_state, wallet["address"], include_checkpoint_health=True)
            f_qs = [
                (n, ex.submit(mcp_call, "quote_domain", {"name": n}))
                for n in cand_names
            ]
            caps = f_caps.result()
            ec = f_ec.result()
            _, mkt = f_mkt.result()
            bal = f_bal.result()
            quotes = [{"name": n, "quote": fq.result().get("data")} for n, fq in f_qs]
        bal.pop("raw_txs", None)
        cp_health = bal.get("checkpoint_health") or {}
        active_watches = len(load_watch_queue().get("items", {}))

        # Public data ONLY — private key NEVER leaves local memory
        context = {
            "goal": args.goal,
            "wallet_alias": alias,
            "wallet_address": wallet["address"],
            "wallet_onchain_balance": bal.get("effective_spendable_poa", "0.000000"),
            "wallet_dual_clock_balance": {
                "checkpointed_poa": bal.get("checkpointed_poa", "0.000000"),
                "checkpoint_height": bal.get("checkpoint_height"),
                "checkpoint_age_min": cp_health.get("checkpoint_age_min"),
                "checkpoint_verdict": cp_health.get("verdict"),
                "open_window_final_in_poa": bal.get("open_window_final_in_poa", "0.000000"),
                "open_window_pending_out_poa": bal.get("open_window_pending_out_poa", "0.000000"),
                "local_unseen_out_poa": bal.get("local_unseen_out_poa", "0.000000"),
                "effective_spendable_poa": bal.get("effective_spendable_poa", "0.000000"),
                "ready_for_escrow_detect": bal.get("ready_for_escrow_detect", []),
                "active_watch_count": active_watches,
            },
            "max_poa_cap": format_micros_to_poa(cap_micros),
            "escrow_capabilities": {
                "enabled": ec.get("enabled"),
                "paused": ec.get("paused"),
                "held": ec.get("held"),
                "address": ec.get("address"),
                "minListingPrice": ec.get("minListingPrice"),
                "newNamePrices": caps.get("poaNewNamePrices"),
                "instantSettlement": ec.get("instantSettlement"),
            },
            "market_snapshot": {
                "auctions": ((mkt or {}).get("auctions") or [])[:15] if isinstance(mkt, dict) else [],
                "listings": ((mkt or {}).get("listings") or [])[:15] if isinstance(mkt, dict) else [],
            },
            "candidate_quotes": quotes,
        }

        raw_plan = call_venice_json(model, PLANNER_SYSTEM_PROMPT, context)
        validated = validate_plan_caps(raw_plan, cap_micros)
        plan_doc = {
            "plan_id": plan_id,
            "created_at": int(time.time()),
            "model": model,
            "goal": args.goal,
            "wallet_alias": alias,
            "wallet_address": wallet["address"],
            "status": "awaiting_approval",
            **validated,
        }
        pfile = plans_dir() / f"{plan_id}.json"
        pfile.write_text(json.dumps(plan_doc, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(pfile, 0o600)
        except Exception:
            pass

        binding = canonical_binding(
            op="execute_complex_plan",
            wallet_alias=alias,
            actor=wallet["address"],
            target=plan_id,
            amount_micros=validated["total_micros"],
            params={"plan_id": plan_id, "steps": validated["steps"]},
        )
        tok = mint_token(binding, ttl_s=300, summary=f"Execute {plan_id} ({validated['total_poa']} POA cap)")

        out = {
            "ok": True,
            "plan": plan_doc,
            "plan_file": str(pfile),
            "confirm_token": tok["confirm_token"],
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))

        if args.notify:
            step_lines = [
                f"{s['step']}. {s['target']} ({s['kind']}) — {format_poa_human(s['estimated_poa'])} POA"
                for s in validated["steps"][:10]
            ]
            if len(validated["steps"]) > 10:
                step_lines.append(f"…and {len(validated['steps']) - 10} more steps")
            card = (
                f"🛒 Plan Ready: {validated['title']}\n"
                f"• Wallet: {alias} · Spend: {format_poa_human(validated['total_poa'])} / {format_poa_human(validated['max_cap_poa'])} POA cap\n\n"
                + "\n".join(step_lines)
                + f"\n\nExpires in {tok['ttl_s']}s — tap to approve or run step-by-step:"
            )
            send_preset("confirm-plan", text=card)
        return 0
    except Exception as e:
        if args.notify:
            notify_process_failed(
                "Buy/Sell Planner",
                process_id=plan_id,
                error_code="PLAN_FAILED",
                reason=str(e),
                safety_status="🛡️ 0 POA spent — plan aborted.",
            )
        print(json.dumps({"ok": False, "plan_id": plan_id, "error": redact_secrets(str(e))}, indent=2))
        return 2


def cmd_sweep(args: argparse.Namespace) -> int:
    """Fast parallel availability + quote check across up to 30 names/emoji."""
    names = [n.strip() for n in args.names.split(",") if n.strip()][:30]
    if not names:
        raise ValueError("Provide --names 'name1,name2,🚀'")
    if args.notify:
        notify_process_started("Name Sweep", details=f"Checking {len(names)} names")

    def _quote_one(n: str) -> Dict[str, Any]:
        q = mcp_call("quote_domain", {"name": n})
        d = q.get("data") or {}
        return {
            "name": n,
            "available": bool(d.get("available")),
            "poaPrice": d.get("poaPrice"),
            "owner": d.get("owner"),
            "blockedBy": d.get("blockedBy"),
        }

    with ThreadPoolExecutor(max_workers=min(8, len(names))) as ex:
        results = list(ex.map(_quote_one, names))
    avail = [r for r in results if r["available"]]
    out = {"ok": True, "checked": len(results), "available_count": len(avail), "results": results}
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(
            "Name Sweep",
            summary=f"{len(avail)}/{len(results)} available",
            preset="domains",
        )
    return 0


def cmd_list_plans(args: argparse.Namespace) -> int:
    rows = []
    for f in sorted(plans_dir().glob("plan_*.json"), reverse=True)[:20]:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            rows.append(
                {
                    "plan_id": d.get("plan_id"),
                    "title": d.get("title"),
                    "status": d.get("status"),
                    "total_poa": d.get("total_poa"),
                    "steps": len(d.get("steps", [])),
                    "model": d.get("model"),
                }
            )
        except Exception:
            pass
    print(json.dumps({"ok": True, "count": len(rows), "plans": rows}, indent=2))
    return 0


def cmd_show_plan(args: argparse.Namespace) -> int:
    f = plans_dir() / f"{args.plan_id}.json"
    if not f.exists():
        raise FileNotFoundError(f"Plan '{args.plan_id}' not found.")
    print(f.read_text(encoding="utf-8"))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Complex Buy/Sell Plan Builder (Uncensored Venice Models Only)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("build", help="Synthesize a cap-checked multi-step buy/sell/auction DAG")
    p_b.add_argument("--goal", required=True)
    p_b.add_argument("--wallet", default=None)
    p_b.add_argument("--max-poa", required=True, help="Hard POA spend cap (e.g. 1200 or 500.000000)")
    p_b.add_argument("--names", default="", help="Optional comma-separated candidate domain names to quote")
    p_b.add_argument("--model", default=DEFAULT_PLANNER_MODEL)
    p_b.add_argument("--notify", action="store_true")

    p_sw = sub.add_parser("sweep", help="Batch availability & price check across names/emoji")
    p_sw.add_argument("--names", required=True)
    p_sw.add_argument("--notify", action="store_true")

    sub.add_parser("list", help="List saved complex buy/sell plans")

    p_sh = sub.add_parser("show", help="Show full JSON of a saved plan")
    p_sh.add_argument("--plan-id", required=True)

    args = parser.parse_args()
    dispatch = {"build": cmd_build, "sweep": cmd_sweep, "list": cmd_list_plans, "show": cmd_show_plan}
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
