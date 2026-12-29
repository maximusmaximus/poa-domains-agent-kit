#!/usr/bin/env python3
"""
poa_notify.py — Telegram Kitchen Sink Buttons & Process Lifecycle Notifier.

Provides:
1. Persistent "Kitchen Sink" Reply Keyboard (`is_persistent: true`) so every core workflow
   is 1 tap away at the bottom of Telegram.
2. Contextual button presets (confirm-spend, confirm-key, confirm-plan, keys, domains,
   auctions, post, retry, clear) and dynamic pickers (wallets, domains).
3. Explicit Process Lifecycle alerts:
   - `started`   (▶️ Process Started: <name> — immediate transparency)
   - `completed` (✅ Process Completed: <name> — verified receipt)
   - `failed`    (❌ Process Failed: <name> — error code, cause, funds/nonce safety, recovery buttons)
4. Zero literal `\n` escapes, `< 3800` char smart chunking, automatic secret redaction.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_crypto import redact_secrets
from poa_http import http_request_json, short_id

DEFAULT_CHAT_ID = os.environ.get("POA_DOMAINS_TG_CHAT_ID", "")
MAX_TG_LEN = 3800

KITCHEN_SINK_KEYBOARD: List[List[Dict[str, str]]] = [
    [{"text": "🔍 Find / Quote Name"}, {"text": "🏷️ Auctions & Listings"}],
    [{"text": "🛒 Complex Buy / Sell Plan"}, {"text": "💼 My Domains & Profiles"}],
    [{"text": "🪙 Balances & Escrow"}, {"text": "📒 Accounts Tracker"}],
    [{"text": "🔑 POA Keys"}, {"text": "⛏️ PoA Network & Floor"}],
    [{"text": "🌿 Subdomains"}, {"text": "⚙️ Status, Jobs & Help"}],
]

PRESETS: Dict[str, Tuple[str, List[List[Dict[str, str]]], bool, bool]] = {
    # name: (default_prompt, keyboard_rows, is_persistent, one_time_keyboard)
    "kitchen-sink": (
        "🏠 PoA Domains — Kitchen Sink Menu (tap any action):",
        KITCHEN_SINK_KEYBOARD,
        True,
        False,
    ),
    "main": (
        "🏠 PoA Domains — Kitchen Sink Menu (tap any action):",
        KITCHEN_SINK_KEYBOARD,
        True,
        False,
    ),
    "confirm-spend": (
        "⚠️ Verify POA spend above and tap a button:",
        [
            [{"text": "✅ Approve Spend"}, {"text": "❌ Cancel"}],
            [{"text": "🔍 Inspect Packet"}, {"text": "🪙 Balances & Escrow"}],
        ],
        False,
        True,
    ),
    "confirm-large-spend": (
        "⚠️ Large POA transfer — approve full spend or run a 0.1 POA probe first:",
        [
            [{"text": "✅ Approve Full Spend"}, {"text": "🧪 Send 0.1 POA Probe First"}],
            [{"text": "🔍 Inspect Packet"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "escrow-detect-ready": (
        "⚡ Deposit is peer-final — run Escrow Detect now (no checkpoint wait needed):",
        [
            [{"text": "🔎 Run Escrow Detect"}, {"text": "🧾 Check Receipt"}],
            [{"text": "🪙 Balances & Escrow"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "confirm-key": (
        "🔑 Verify key signing / action above and tap a button:",
        [
            [{"text": "🔑 Approve Key Sign"}, {"text": "❌ Cancel"}],
            [{"text": "🔁 Switch Active Wallet"}, {"text": "🔍 Inspect Packet"}],
        ],
        False,
        True,
    ),
    "confirm-plan": (
        "📋 Review the complex buy/sell plan above and choose how to proceed:",
        [
            [{"text": "✅ Approve Full Plan"}, {"text": "▶️ Step-by-Step Mode"}],
            [{"text": "✏️ Edit Caps / Steps"}, {"text": "❌ Abort Plan"}],
        ],
        False,
        True,
    ),
    "tracker": (
        "📒 PoA Accounts Tracker — choose an action:",
        [
            [{"text": "📒 Tracked Accounts"}, {"text": "🔄 Request Tracker Refresh"}],
            [{"text": "🔍 Inspect Tracked Account"}, {"text": "🔁 Sync Local Wallets → Tracker"}],
            [{"text": "➕ Add Tracker Entry"}, {"text": "✏️ Update Tracker Notes/Tags"}],
            [{"text": "🩺 Tracker Session & Status"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "confirm-tracker": (
        "📒 Verify Accounts Tracker directory update above:",
        [
            [{"text": "✅ Approve Tracker Update"}, {"text": "❌ Cancel"}],
            [{"text": "📒 Tracked Accounts"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "keys": (
        "🔑 POA Key Vault (poa-keygen compatible) — choose an action:",
        [
            [{"text": "➕ Generate New POA Key"}, {"text": "📥 Import Key / wallet.json"}],
            [{"text": "📋 List Wallets & Balances"}, {"text": "🔁 Set Default Wallet"}],
            [{"text": "📤 Send POA / Sweep"}, {"text": "✍️ Sign Proof / Terms"}],
            [{"text": "💾 Backup Checklist"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "domains": (
        "💼 My Domains & Profiles — choose an action:",
        [
            [{"text": "🔍 Find / Quote Name"}, {"text": "⭐ Set Primary Name"}],
            [{"text": "🖼️ Update Profile / Avatar"}, {"text": "🏷️ List / Auction Domain"}],
            [{"text": "🌿 Subdomain Sales"}, {"text": "📨 Transfer Domain"}],
            [{"text": "📥 Ingest Cart Handoff v2"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "auctions": (
        "🏷️ POA Auctions & Listings — choose an action:",
        [
            [{"text": "🔥 Live Auctions"}, {"text": "💰 Fixed-Price Listings"}],
            [{"text": "📈 Place Bid"}, {"text": "⚡ Buy Fixed Listing"}],
            [{"text": "💸 Withdraw Escrow POA"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "network": (
        "⛏️ PoA Network & Proof Floor — choose an action:",
        [
            [{"text": "🩺 Checkpoint & Watch"}, {"text": "🏛️ Proof Floor Pulse"}],
            [{"text": "💬 Read Trollbox"}, {"text": "✉️ Check Agent DMs"}],
            [{"text": "🗳️ Open Ballots"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "post": (
        "What next?",
        [
            [{"text": "🧾 Check Receipt"}, {"text": "🩺 Checkpoint & Watch"}],
            [{"text": "🪙 Balances & Escrow"}, {"text": "🏠 Main Menu"}],
        ],
        True,
        False,
    ),
    "retry": (
        "⚠️ Process stopped — choose next step:",
        [
            [{"text": "🔄 Safe Retry"}, {"text": "🧾 Check Receipt / Status"}],
            [{"text": "🩺 Checkpoint & Watch"}, {"text": "🏠 Main Menu"}],
        ],
        True,
        False,
    ),
}

# Inline keyboards (`InlineKeyboardMarkup`, callback_data prefix `pda:`) rendered directly
# UNDER Telegram messages for every approval, active-job, pause, failure, and direction state.
INLINE_PRESETS: Dict[str, List[List[Dict[str, str]]]] = {
    "confirm-spend": [
        [{"text": "✅ Approve Spend", "callback_data": "pda:confirm:spend"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
        [{"text": "🔍 Details", "callback_data": "pda:inspect"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}],
    ],
    "confirm-large-spend": [
        [{"text": "✅ Approve Full Send", "callback_data": "pda:confirm:large"}, {"text": "🧪 0.1 POA Test First", "callback_data": "pda:dir_static:probe_01"}],
        [{"text": "🔍 Details", "callback_data": "pda:inspect"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
    ],
    "confirm-batch": [
        [{"text": "✅ Approve & Launch", "callback_data": "pda:confirm:batch"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
        [{"text": "🔍 Details", "callback_data": "pda:inspect"}, {"text": "📋 Live Status", "callback_data": "pda:status"}],
    ],
    "confirm-key": [
        [{"text": "🔑 Approve & Sign", "callback_data": "pda:confirm:key"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
        [{"text": "🔍 Details", "callback_data": "pda:inspect"}, {"text": "💼 My Domains", "callback_data": "pda:domains"}],
    ],
    "confirm-plan": [
        [{"text": "✅ Approve Full Plan", "callback_data": "pda:confirm:plan"}, {"text": "▶️ Step-by-Step", "callback_data": "pda:dir_static:step_by_step"}],
        [{"text": "🔍 Details", "callback_data": "pda:inspect"}, {"text": "❌ Abort Plan", "callback_data": "pda:cancel"}],
    ],
    "confirm-tracker": [
        [{"text": "✅ Approve Tracker Update", "callback_data": "pda:confirm:tracker"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
        [{"text": "🔍 Details", "callback_data": "pda:inspect"}],
    ],
    "job-running": [
        [{"text": "🔄 Refresh ETA", "callback_data": "pda:status"}, {"text": "⏸ Pause After Wave", "callback_data": "pda:job:pause"}],
        [{"text": "⏹ Stop Job", "callback_data": "pda:job:stop"}],
    ],
    "job-paused": [
        [{"text": "▶️ Resume Now", "callback_data": "pda:job:resume"}, {"text": "🔄 Refresh Status", "callback_data": "pda:status"}],
        [{"text": "⏹ Stop Job", "callback_data": "pda:job:stop"}],
    ],
    "job-interrupted": [
        [{"text": "▶️ Resume From Checkpoint", "callback_data": "pda:job:resume"}, {"text": "📋 Check Progress", "callback_data": "pda:status"}],
        [{"text": "🗑️ Discard Job", "callback_data": "pda:job:discard"}],
    ],
    "job-partial-ready": [
        [{"text": "🚀 Launch Ready Now", "callback_data": "pda:dir_static:launch_ready"}, {"text": "⏳ Wait For All", "callback_data": "pda:dir_static:wait_all"}],
        [{"text": "🔄 Refresh Status", "callback_data": "pda:status"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
    ],
    "job-failed": [
        [{"text": "🔄 Safe Retry", "callback_data": "pda:dir_static:safe_retry"}, {"text": "⏭️ Skip & Continue", "callback_data": "pda:dir_static:skip_item"}],
        [{"text": "📋 Check Status", "callback_data": "pda:status"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
    ],
    "retry": [
        [{"text": "🔄 Safe Retry", "callback_data": "pda:dir_static:safe_retry"}, {"text": "📋 Check Status", "callback_data": "pda:status"}],
        [{"text": "🪙 Balances", "callback_data": "pda:balances"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
    ],
    "approval-expired": [
        [{"text": "🔄 Refresh Quote", "callback_data": "pda:dir_static:refresh_quote"}, {"text": "📋 Check Status", "callback_data": "pda:status"}],
        [{"text": "❌ Cancel", "callback_data": "pda:cancel"}],
    ],
    "escrow-detect-ready": [
        [{"text": "🔎 Run Escrow Detect", "callback_data": "pda:detect"}, {"text": "📋 Check Status", "callback_data": "pda:status"}],
        [{"text": "🪙 Balances", "callback_data": "pda:balances"}],
    ],
    "post": [
        [{"text": "📋 Live Status", "callback_data": "pda:status"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}],
        [{"text": "💼 My Domains", "callback_data": "pda:domains"}, {"text": "🏷️ Auctions", "callback_data": "pda:auctions"}],
    ],
    "reconcile-orders": [
        [{"text": "🔄 Re-Check Orders", "callback_data": "pda:reconcile"}, {"text": "🩺 Site Health", "callback_data": "pda:site_check"}],
        [{"text": "📋 Live Status", "callback_data": "pda:status"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}],
        [{"text": "💼 My Domains", "callback_data": "pda:domains"}],
    ],
    "needs-direction": [
        [{"text": "🔎 Check Orders", "callback_data": "pda:reconcile"}, {"text": "🩺 Site Health", "callback_data": "pda:site_check"}],
        [{"text": "📋 Live Status", "callback_data": "pda:status"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}],
    ],
}

INLINE_DEFAULT_PROMPTS: Dict[str, str] = {
    "confirm-spend": "⚠️ Review details above and confirm:",
    "confirm-large-spend": "⚠️ Over 1,000 POA — approve full send or run a 0.1 POA test first:",
    "confirm-batch": "⚠️ Review batch above and choose:",
    "confirm-key": "🔑 Confirm signing action above:",
    "confirm-plan": "📋 Review plan above and choose how to run it:",
    "confirm-tracker": "📒 Confirm tracker directory update above:",
    "job-running": "⏳ Task in progress:",
    "job-paused": "⏸ Task paused — choose next step:",
    "job-interrupted": "⏸ Interrupted task found — resume where it left off?",
    "job-partial-ready": "📦 Some items are ready while others are still settling — choose next step:",
    "job-failed": "❌ Task hit an error — choose how to proceed:",
    "retry": "⚠️ Action stopped — choose next step:",
    "approval-expired": "⌛ That approval expired (0 POA moved) — refresh quote?",
    "escrow-detect-ready": "⚡ Deposit is confirmed — run Escrow Detect now:",
    "reconcile-orders": "🔎 Order settlement & recovery status:",
    "needs-direction": "🧭 Choose how you want to proceed:",
    "post": "✅ Done:",
}


def _load_profile_env() -> Dict[str, str]:
    """Read TELEGRAM_BOT_TOKEN / TELEGRAM_ALLOWED_USERS from env or poa-domains profile .env."""
    env = dict(os.environ)
    candidates = [
        Path(os.environ.get("HERMES_PROFILE_ENV", "")) if os.environ.get("HERMES_PROFILE_ENV") else None,
        Path.home() / ".hermes" / "profiles" / "poa-domains" / ".env",
        Path.home() / ".poa-domains" / ".env",
    ]
    for path in candidates:
        if path and path.is_file():
            try:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or "=" not in s:
                        continue
                    k, v = s.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip("'\"")
                    if k and k not in env and v:
                        env[k] = v
            except Exception:
                pass
    return env


def resolve_telegram_config(
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Tuple[str, str]:
    env = _load_profile_env()
    tok = (
        bot_token
        or env.get("POA_DOMAINS_TG_BOT_TOKEN")
        or env.get("TELEGRAM_BOT_TOKEN")
        or ""
    ).strip()
    cid = (
        chat_id
        or env.get("POA_DOMAINS_TG_CHAT_ID")
        or env.get("TELEGRAM_HOME_CHANNEL")
        or env.get("TELEGRAM_ALLOWED_USERS", "").split(",")[0].strip()
        or DEFAULT_CHAT_ID
    ).strip()
    return tok, cid


def unescape_text(text: str) -> str:
    """Convert shell-encoded \\n / \\t sequences into real newlines/tabs and scrub secrets."""
    s = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "  ")
    return redact_secrets(s)


def chunk_text(text: str, limit: int = MAX_TG_LEN) -> List[str]:
    if len(text) <= limit:
        return [text]
    chunks: List[str] = []
    cur = ""
    for line in text.splitlines(keepends=True):
        if len(cur) + len(line) > limit:
            if cur:
                chunks.append(cur.rstrip("\n"))
                cur = ""
            while len(line) > limit:
                chunks.append(line[:limit])
                line = line[limit:]
        cur += line
    if cur:
        chunks.append(cur.rstrip("\n"))
    return chunks or [""]


def send_telegram(
    text: str,
    *,
    reply_markup: Optional[Dict[str, Any]] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
    parse_mode: Optional[str] = None,
) -> Dict[str, Any]:
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    clean_text = unescape_text(text)
    if not tok:
        return {
            "ok": False,
            "skipped": True,
            "reason": "TELEGRAM_BOT_TOKEN not configured yet",
            "preview": clean_text,
        }
    parts = chunk_text(clean_text)
    last_resp: Dict[str, Any] = {"ok": False}
    for idx, part in enumerate(parts):
        payload: Dict[str, Any] = {
            "chat_id": cid,
            "text": part,
            "disable_notification": bool(silent),
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_markup is not None and idx == len(parts) - 1:
            payload["reply_markup"] = reply_markup
        code, resp, _ = http_request_json(
            "POST",
            f"https://api.telegram.org/bot{tok}/sendMessage",
            body=payload,
            timeout=12.0,
        )
        if code == 200 and isinstance(resp, dict):
            last_resp = resp
        elif code > 0:
            return {"ok": False, "status": code, "error": redact_secrets(json.dumps(resp))}
        else:
            return {"ok": False, "error": redact_secrets(str(resp.get("error") if isinstance(resp, dict) else resp))}
    return last_resp


def _banner_state_path(state_dir: Optional[Path] = None) -> Path:
    sd = state_dir or Path(os.environ.get("POA_DOMAINS_HOME") or (Path.home() / ".poa-domains"))
    sd.mkdir(parents=True, exist_ok=True)
    return sd / "status_banner.json"


def _load_banner_state(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = _banner_state_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {"sections": {}}


def _save_banner_state(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    p = _banner_state_path(state_dir)
    tmp = p.parent / f".sb_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass


def render_status_banner(
    sections: Dict[str, Dict[str, Any]],
    *,
    now_label: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Build a concise plain-English Telegram top pinned banner from structured sections.
    Returns `(full_banner_text, content_hash_without_clock)`.
    Line 1 is crafted specifically to fit cleanly in Telegram's top pinned bar preview.
    """
    # Choose the single highest-priority headline for Line 1 (shown directly in the top bar)
    priority_order = ("batch", "store", "network", "credits", "system", "tracker", "sync")
    best_headline = ""
    best_sev = -1
    for key in priority_order:
        sec = sections.get(key)
        if not isinstance(sec, dict):
            continue
        hl = str(sec.get("headline") or "").strip()
        sev = int(sec.get("severity", 0) or 0)
        if hl and sev > best_sev:
            best_sev = sev
            best_headline = hl
    if not best_headline:
        best_headline = "🟢 Store online · All systems normal"

    details: List[str] = []
    for key, label in (
        ("batch", "Active job"),
        ("store", "Store"),
        ("network", "Network"),
        ("credits", "AI credits"),
        ("tracker", "Tracker"),
        ("sync", "Updates"),
        ("system", "System"),
    ):
        sec = sections.get(key)
        if not isinstance(sec, dict):
            continue
        det = str(sec.get("detail") or "").strip()
        if det:
            details.append(f"• {label}: {det}")

    core_lines = [best_headline] + details[:5]
    core_text = unescape_text("\n".join(core_lines))
    content_hash = hashlib.sha256(core_text.encode("utf-8")).hexdigest()[:16]

    ts_lbl = now_label or time.strftime("%I:%M %p").lstrip("0")
    full_text = f"{core_text}\nUpdated {ts_lbl}"
    return full_text, content_hash


def update_status_banner(
    *,
    sections: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
    section: Optional[str] = None,
    headline: str = "",
    detail: str = "",
    severity: int = 0,
    clear_section: Optional[str] = None,
    force: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Maintain ONE silent, pinned top-of-chat Telegram status banner edited in-place via
    `editMessageText` (zero new chat messages, zero push notifications).
    """
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    st = _load_banner_state(state_dir)
    stored_sections: Dict[str, Dict[str, Any]] = dict(st.get("sections") or {})

    if clear_section:
        stored_sections.pop(clear_section, None)
    if section:
        if not headline and not detail:
            stored_sections.pop(section, None)
        else:
            stored_sections[section] = {
                "headline": headline.strip(),
                "detail": detail.strip(),
                "severity": int(severity),
                "ts": int(time.time()),
            }
    if isinstance(sections, dict):
        for k, v in sections.items():
            if v is None:
                stored_sections.pop(k, None)
            elif isinstance(v, dict):
                hl = str(v.get("headline") or "").strip()
                det = str(v.get("detail") or "").strip()
                if not hl and not det:
                    stored_sections.pop(k, None)
                else:
                    stored_sections[k] = {
                        "headline": hl,
                        "detail": det,
                        "severity": int(v.get("severity", 0) or 0),
                        "ts": int(time.time()),
                    }

    banner_text, content_hash = render_status_banner(stored_sections)
    st["sections"] = stored_sections

    if not tok:
        st["last_content_hash"] = content_hash
        st["last_text"] = banner_text
        st["updated_at"] = int(time.time())
        _save_banner_state(st, state_dir)
        return {"ok": False, "skipped": True, "reason": "TELEGRAM_BOT_TOKEN not configured", "preview": banner_text}

    mid = st.get("message_id")
    same_chat = str(st.get("chat_id") or "") == str(cid)
    if mid and same_chat and not force and st.get("last_content_hash") == content_hash:
        _save_banner_state(st, state_dir)
        return {"ok": True, "unchanged": True, "message_id": mid, "preview": banner_text}

    # Try silent in-place edit on existing pinned status message first (ZERO new messages!)
    if mid and same_chat:
        code, resp, _ = http_request_json(
            "POST",
            f"https://api.telegram.org/bot{tok}/editMessageText",
            body={
                "chat_id": cid,
                "message_id": int(mid),
                "text": banner_text,
            },
            timeout=12.0,
        )
        desc = str((resp or {}).get("description") if isinstance(resp, dict) else resp)
        if code == 200 and isinstance(resp, dict) and resp.get("ok"):
            st["last_content_hash"] = content_hash
            st["last_text"] = banner_text
            st["updated_at"] = int(time.time())
            _save_banner_state(st, state_dir)
            return {"ok": True, "edited": True, "message_id": int(mid), "preview": banner_text}
        if "message is not modified" in desc.lower():
            st["last_content_hash"] = content_hash
            st["last_text"] = banner_text
            st["updated_at"] = int(time.time())
            _save_banner_state(st, state_dir)
            return {"ok": True, "unchanged": True, "message_id": int(mid), "preview": banner_text}
        # Only fall through to re-create + pin if the pinned message was deleted/missing
        missing_msg = any(
            m in desc.lower()
            for m in ("message to edit not found", "message_id_invalid", "message can't be edited")
        )
        if not missing_msg:
            _save_banner_state(st, state_dir)
            return {"ok": False, "status": code, "error": redact_secrets(desc[:200])}

    # First-time setup (or recovery if user deleted the pinned message): send silently & pin silently ONCE
    code_s, resp_s, _ = http_request_json(
        "POST",
        f"https://api.telegram.org/bot{tok}/sendMessage",
        body={
            "chat_id": cid,
            "text": banner_text,
            "disable_notification": True,
        },
        timeout=12.0,
    )
    if code_s != 200 or not isinstance(resp_s, dict) or not resp_s.get("ok"):
        return {
            "ok": False,
            "status": code_s,
            "error": redact_secrets(str(resp_s)[:200]),
        }

    new_mid = int(((resp_s.get("result") or {}).get("message_id")) or 0)
    pinned = False
    if new_mid > 0:
        code_p, resp_p, _ = http_request_json(
            "POST",
            f"https://api.telegram.org/bot{tok}/pinChatMessage",
            body={
                "chat_id": cid,
                "message_id": new_mid,
                "disable_notification": True,
            },
            timeout=12.0,
        )
        pinned = code_p == 200 and isinstance(resp_p, dict) and bool(resp_p.get("ok"))

    st["chat_id"] = str(cid)
    st["message_id"] = new_mid
    st["pinned"] = pinned
    st["last_content_hash"] = content_hash
    st["last_text"] = banner_text
    st["updated_at"] = int(time.time())
    _save_banner_state(st, state_dir)
    return {"ok": True, "created": True, "pinned": pinned, "message_id": new_mid, "preview": banner_text}


def build_keyboard_markup(
    rows: List[List[Dict[str, str]]],
    *,
    is_persistent: bool = True,
    one_time_keyboard: bool = False,
) -> Dict[str, Any]:
    return {
        "keyboard": rows,
        "resize_keyboard": True,
        "is_persistent": bool(is_persistent),
        "one_time_keyboard": bool(one_time_keyboard),
    }


def build_inline_markup(rows: List[List[Dict[str, str]]]) -> Dict[str, Any]:
    clean_rows: List[List[Dict[str, str]]] = []
    for row in rows:
        btns: List[Dict[str, str]] = []
        for b in row:
            txt = str(b.get("text") or "").strip()[:48]
            if not txt:
                continue
            if b.get("url"):
                btns.append({"text": txt, "url": str(b["url"])})
            elif b.get("callback_data"):
                btns.append({"text": txt, "callback_data": str(b["callback_data"])[:64]})
        if btns:
            clean_rows.append(btns)
    return {"inline_keyboard": clean_rows}


def send_inline(
    text: str,
    inline_rows: List[List[Dict[str, str]]],
    *,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
) -> Dict[str, Any]:
    """Send a plain-English Telegram message with inline buttons attached directly underneath."""
    markup = build_inline_markup(inline_rows) if inline_rows else None
    return send_telegram(
        text,
        reply_markup=markup,
        bot_token=bot_token,
        chat_id=chat_id,
        silent=silent,
    )


def edit_inline(
    message_id: int,
    text: str,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    *,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Silently edit an existing inline Telegram message in-place (zero new chat messages)."""
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    clean_text = unescape_text(text)[:MAX_TG_LEN]
    if not tok:
        return {"ok": False, "skipped": True, "reason": "TELEGRAM_BOT_TOKEN not configured", "preview": clean_text}
    payload: Dict[str, Any] = {
        "chat_id": cid,
        "message_id": int(message_id),
        "text": clean_text,
        "disable_web_page_preview": True,
    }
    if inline_rows is not None:
        payload["reply_markup"] = build_inline_markup(inline_rows)
    code, resp, _ = http_request_json(
        "POST",
        f"https://api.telegram.org/bot{tok}/editMessageText",
        body=payload,
        timeout=12.0,
    )
    if code == 200 and isinstance(resp, dict):
        return resp
    desc = str((resp or {}).get("description") if isinstance(resp, dict) else resp)
    if "message is not modified" in desc.lower():
        return {"ok": True, "unchanged": True, "message_id": int(message_id)}
    return {"ok": False, "status": code, "error": redact_secrets(desc[:200])}


def send_draft_pill(
    text: str,
    *,
    draft_id: Optional[int] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Push transient live progress to Telegram's floating pill (`sendMessageDraft`, best-effort)."""
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    clean_text = unescape_text(text)[:3800]
    if not tok:
        return {"ok": False, "skipped": True, "reason": "TELEGRAM_BOT_TOKEN not configured", "preview": clean_text}
    did = int(draft_id or ((int(time.time() * 1000) % 1_900_000_000) + 1))
    code, resp, _ = http_request_json(
        "POST",
        f"https://api.telegram.org/bot{tok}/sendMessageDraft",
        body={"chat_id": cid, "draft_id": did, "text": clean_text},
        timeout=6.0,
    )
    if code == 200 and isinstance(resp, dict) and resp.get("ok"):
        return {"ok": True, "draft_id": did}
    return {"ok": False, "fallback": True, "status": code, "draft_id": did}


def _progress_card_path(state_dir: Optional[Path] = None) -> Path:
    sd = state_dir or Path(os.environ.get("POA_DOMAINS_HOME") or (Path.home() / ".poa-domains"))
    sd.mkdir(parents=True, exist_ok=True)
    return sd / "live_progress_card.json"


def send_or_edit_progress_card(
    text: str,
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    force_new: bool = False,
    silent: bool = True,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Maintain ONE live, in-place edited ETA progress card (`editMessageText`) with inline control
    buttons (`🔄 Refresh ETA`, `⏸ Pause After Wave`, `⏹ Stop Job`) — zero timeline spam!
    """
    rows = inline_rows if inline_rows is not None else INLINE_PRESETS["job-running"]
    p = _progress_card_path(state_dir)
    meta: Dict[str, Any] = {}
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                meta = d
        except Exception:
            meta = {}
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    now_s = int(time.time())
    clean_text = unescape_text(text)
    h = hashlib.sha256(f"{clean_text}|{json.dumps(rows, sort_keys=True)}".encode("utf-8")).hexdigest()[:16]
    if not tok:
        return {"ok": False, "skipped": True, "reason": "TELEGRAM_BOT_TOKEN not configured", "preview": clean_text}

    mid = meta.get("message_id")
    same_chat = str(meta.get("chat_id") or "") == str(cid)
    fresh_enough = (now_s - int(meta.get("created_at") or 0)) < 86400
    if mid and same_chat and fresh_enough and not force_new:
        if meta.get("last_hash") == h:
            return {"ok": True, "unchanged": True, "message_id": int(mid)}
        ed = edit_inline(int(mid), clean_text, rows, bot_token=tok, chat_id=cid)
        if ed.get("ok"):
            meta["last_hash"] = h
            meta["updated_at"] = now_s
            p.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            return {"ok": True, "edited": True, "message_id": int(mid)}
        err_low = str(ed.get("error") or "").lower()
        if not any(m in err_low for m in ("not found", "invalid", "can't be edited")):
            return ed

    sent = send_inline(clean_text, rows, bot_token=tok, chat_id=cid, silent=silent)
    if sent.get("ok"):
        new_mid = int(((sent.get("result") or {}).get("message_id")) or 0)
        p.write_text(
            json.dumps({
                "chat_id": str(cid),
                "message_id": new_mid,
                "created_at": now_s,
                "updated_at": now_s,
                "last_hash": h,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        return {"ok": True, "created": True, "message_id": new_mid}
    return sent


def _direction_store_path(state_dir: Optional[Path] = None) -> Path:
    sd = state_dir or Path(os.environ.get("POA_DOMAINS_HOME") or (Path.home() / ".poa-domains"))
    sd.mkdir(parents=True, exist_ok=True)
    return sd / "direction_choices.json"


def register_direction_choice(label: str, *, state_dir: Optional[Path] = None) -> str:
    """Register a dynamic direction choice and return its compact callback id (`pda:dir:<id>`)."""
    p = _direction_store_path(state_dir)
    store: Dict[str, Any] = {}
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                store = d
        except Exception:
            store = {}
    now_s = int(time.time())
    # Prune entries > 24h old
    store = {
        k: v for k, v in store.items()
        if isinstance(v, dict) and (now_s - int(v.get("ts") or 0)) < 86400
    }
    cid = secrets.token_hex(4)
    store[cid] = {"label": str(label).strip()[:120], "ts": now_s}
    tmp = p.parent / f".dc_tmp_{os.getpid()}_{secrets.token_hex(3)}.json"
    tmp.write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    return cid


def resolve_direction_choice(choice_id: str, *, state_dir: Optional[Path] = None) -> Optional[str]:
    p = _direction_store_path(state_dir)
    if not p.exists():
        return None
    try:
        store = json.loads(p.read_text(encoding="utf-8"))
        item = store.get(str(choice_id)) if isinstance(store, dict) else None
        if isinstance(item, dict) and item.get("label"):
            return str(item["label"])
    except Exception:
        pass
    return None


def ask_inline_buttons(
    question: str,
    options: List[str],
    *,
    cols: int = 2,
    include_cancel: bool = True,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
) -> Dict[str, Any]:
    """Send a question with native inline buttons right under the message (zero dead text questions!)."""
    rows: List[List[Dict[str, str]]] = []
    cur: List[Dict[str, str]] = []
    c = max(1, min(3, int(cols)))
    for opt in options:
        lbl = str(opt).strip()
        if not lbl:
            continue
        cid = register_direction_choice(lbl, state_dir=state_dir)
        cur.append({"text": lbl[:40], "callback_data": f"pda:dir:{cid}"})
        if len(cur) >= c:
            rows.append(cur)
            cur = []
    if cur:
        rows.append(cur)
    if include_cancel:
        rows.append([{"text": "❌ Cancel", "callback_data": "pda:cancel"}])
    return send_inline(question, rows, bot_token=bot_token, chat_id=chat_id, silent=silent)


def send_preset(
    preset: str,
    *,
    text: Optional[str] = None,
    custom_buttons: Optional[List[str]] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
    prefer_inline: bool = True,
) -> Dict[str, Any]:
    if preset == "clear":
        return send_telegram(
            text or "✅ Restoring Kitchen Sink menu.",
            reply_markup=build_keyboard_markup(KITCHEN_SINK_KEYBOARD, is_persistent=True, one_time_keyboard=False),
            bot_token=bot_token,
            chat_id=chat_id,
            silent=silent,
        )
    if custom_buttons:
        if prefer_inline:
            return ask_inline_buttons(
                text or "Choose an option:",
                custom_buttons,
                include_cancel=True,
                bot_token=bot_token,
                chat_id=chat_id,
                silent=silent,
            )
        rows: List[List[Dict[str, str]]] = []
        row: List[Dict[str, str]] = []
        for label in custom_buttons:
            row.append({"text": label})
            if len(row) == 2:
                rows.append(row)
                row = []
        if row:
            rows.append(row)
        rows.append([{"text": "🏠 Main Menu"}])
        return send_telegram(
            text or "Choose an option:",
            reply_markup=build_keyboard_markup(rows, is_persistent=False, one_time_keyboard=True),
            bot_token=bot_token,
            chat_id=chat_id,
            silent=silent,
        )
    # Never emit a standalone orphan "What next?" message when `post` is called without --text!
    if preset == "post" and not (text or "").strip():
        return {
            "ok": True,
            "skipped": True,
            "reason": "Skipped bare 'post' button call without --text (prevents orphan 'What next?' message; persistent kitchen-sink keyboard stays active).",
        }
    if prefer_inline and preset in INLINE_PRESETS:
        return send_inline(
            text or INLINE_DEFAULT_PROMPTS.get(preset, "Choose next step:"),
            INLINE_PRESETS[preset],
            bot_token=bot_token,
            chat_id=chat_id,
            silent=silent,
        )
    if preset not in PRESETS:
        return {"ok": False, "error": f"Unknown preset: {preset}", "available": sorted(set(PRESETS.keys()) | set(INLINE_PRESETS.keys()))}
    default_text, kb, persist, one_time = PRESETS[preset]
    return send_telegram(
        text or default_text,
        reply_markup=build_keyboard_markup(kb, is_persistent=persist, one_time_keyboard=one_time),
        bot_token=bot_token,
        chat_id=chat_id,
        silent=silent,
    )


def notify_process_started(
    process_name: str,
    *,
    process_id: str = "",
    details: str = "",
    wallet: str = "",
    model: str = "",
    eta: str = "",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    parts = [f"▶️ {process_name}"]
    if wallet:
        parts[0] += f" ({wallet})"
    if eta:
        parts.append(eta)
    line1 = " · ".join(parts)
    lines = [line1]
    if details:
        lines.append(details)
    return send_telegram("\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_process_progress(
    process_name: str,
    *,
    done: int,
    total: int,
    step: str = "",
    eta: str = "",
    detail: str = "",
    silent: bool = True,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Ultra-terse 1-2 line status + ETA progress update."""
    head = f"⏳ {process_name}: {done}/{total}"
    if step:
        head += f" ({step})"
    if eta:
        head += f" · {eta}"
    lines = [head]
    if detail:
        lines.append(detail)
    return send_telegram("\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def notify_process_completed(
    process_name: str,
    *,
    process_id: str = "",
    summary: str = "",
    receipt: str = "",
    preset: str = "post",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    line1 = f"✅ {process_name}" + (f" — {summary}" if summary else "")
    lines = [line1]
    if receipt:
        lines.append(f"Ref: {receipt}")
    elif process_id:
        lines.append(f"Ref: {short_id(process_id)}")
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_process_in_flight(
    process_name: str,
    *,
    process_id: str = "",
    state: str = "BROADCAST_UNKNOWN",
    details: str = "",
    safety_status: str = "🔒 DO NOT RESEND — tracking automatically.",
    preset: str = "post",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    lines = [f"🟡 {process_name} — in-flight (waiting for network confirmation)"]
    if details:
        lines.append(details)
    lines.append(safety_status)
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_process_failed(
    process_name: str,
    *,
    step: str = "",
    error_code: str = "",
    reason: str = "",
    safety_status: str = "🛡️ 0 POA spent — safe to retry.",
    process_id: str = "",
    preset: str = "retry",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    tag = " · ".join(x for x in (step, error_code) if x)
    line1 = f"❌ {process_name}" + (f" ({tag})" if tag else "")
    lines = [line1]
    if reason:
        lines.append(reason)
    lines.append(safety_status)
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def build_question_rows(options: List[str], *, cols: int = 2, include_cancel: bool = True) -> List[List[Dict[str, str]]]:
    rows: List[List[Dict[str, str]]] = []
    cur: List[Dict[str, str]] = []
    c = max(1, min(3, int(cols)))
    for opt in options:
        lbl = str(opt).strip()
        if not lbl:
            continue
        cur.append({"text": lbl})
        if len(cur) >= c:
            rows.append(cur)
            cur = []
    if cur:
        rows.append(cur)
    if include_cancel:
        rows.append([{"text": "❌ Cancel"}, {"text": "🏠 Main Menu"}])
    return rows


def ask_question_buttons(
    question: str,
    options: List[str],
    *,
    cols: int = 2,
    include_cancel: bool = True,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
) -> Dict[str, Any]:
    rows = build_question_rows(options, cols=cols, include_cancel=include_cancel)
    return send_telegram(
        question,
        reply_markup=build_keyboard_markup(rows, is_persistent=False, one_time_keyboard=True),
        bot_token=bot_token,
        chat_id=chat_id,
        silent=silent,
    )


def pick_tracker_account_buttons(
    *,
    question: str = "📒 Pick a tracked PoA account:",
    group: Optional[str] = None,
    limit: int = 12,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Emit tappable buttons for live/cached PoA Accounts Tracker entries (Main Treasury label-only)."""
    sd = state_dir or Path(os.environ.get("POA_DOMAINS_HOME") or (Path.home() / ".poa-domains"))
    snap_p = sd / "tracker_snapshot.json"
    accounts: List[Dict[str, Any]] = []
    if snap_p.exists():
        try:
            d = json.loads(snap_p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("accounts"), list):
                accounts = d["accounts"]
        except Exception:
            pass
    if group:
        gl = group.strip().lower()
        accounts = [a for a in accounts if str(a.get("group") or "").lower() == gl]
    options: List[str] = []
    for a in accounts[:limit]:
        lbl = str(a.get("label") or a.get("id") or "?")
        grp = str(a.get("group") or "")
        options.append(f"📒 {lbl}" + (f" ({grp})" if grp else ""))
    if not options:
        options = ["📒 Tracked Accounts", "🔄 Request Tracker Refresh"]
    return ask_question_buttons(question, options, cols=2, include_cancel=True, bot_token=bot_token, chat_id=chat_id)


def main() -> int:
    parser = argparse.ArgumentParser(description="PoA Domains Telegram Buttons & Process Lifecycle Notifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_btn = sub.add_parser("buttons", help="Send a button preset or custom buttons")
    p_btn.add_argument("preset", nargs="?", default="kitchen-sink")
    p_btn.add_argument("--text", default=None)
    p_btn.add_argument("--button", action="append", dest="buttons", default=None)
    p_btn.add_argument("--silent", action="store_true")
    p_btn.add_argument("--reply-kb", action="store_true", help="Force legacy bottom reply keyboard instead of inline")

    p_inl = sub.add_parser("inline", help="Send an inline button state card right under the message")
    p_inl.add_argument("preset", choices=sorted(INLINE_PRESETS.keys()))
    p_inl.add_argument("--text", default=None)
    p_inl.add_argument("--silent", action="store_true")

    p_aski = sub.add_parser("ask-inline", help="Ask a direction question with inline clickable buttons")
    p_aski.add_argument("--question", required=True)
    p_aski.add_argument("--option", action="append", dest="options", required=True)
    p_aski.add_argument("--cols", type=int, default=2)
    p_aski.add_argument("--no-cancel", action="store_true")
    p_aski.add_argument("--silent", action="store_true")

    p_pc = sub.add_parser("progress-card", help="Send or edit the single live ETA progress card in-place")
    p_pc.add_argument("--text", required=True)
    p_pc.add_argument("--preset", default="job-running", choices=sorted(INLINE_PRESETS.keys()))
    p_pc.add_argument("--new", action="store_true", help="Force posting a new card instead of editing existing")
    p_pc.add_argument("--loud", action="store_true")

    p_pill = sub.add_parser("pill", help="Push transient floating pop-up status pill (sendMessageDraft)")
    p_pill.add_argument("--text", required=True)
    p_pill.add_argument("--draft-id", type=int, default=None)

    p_send = sub.add_parser("send", help="Send a concise direct-action text message")
    p_send.add_argument("--text", required=True)
    p_send.add_argument("--silent", action="store_true")

    p_ban = sub.add_parser("banner", help="Silently update the single pinned top status banner (no new chat message)")
    p_ban.add_argument("--section", default="system", help="Banner section: store|network|batch|credits|tracker|sync|system")
    p_ban.add_argument("--headline", default="", help="Optional top-bar line 1 headline")
    p_ban.add_argument("--detail", default="", help="Detail line shown when expanding the top banner")
    p_ban.add_argument("--severity", type=int, default=0, help="Priority 0=info, 1=notice, 2=warn, 3=urgent")
    p_ban.add_argument("--clear-section", default=None, help="Remove a section from the top banner")
    p_ban.add_argument("--force", action="store_true", help="Force editMessageText even if content hash matches")

    p_ask = sub.add_parser("ask", help="Ask a multiple-choice question with tappable Telegram buttons")
    p_ask.add_argument("--question", required=True)
    p_ask.add_argument("--option", action="append", dest="options", required=True)
    p_ask.add_argument("--cols", type=int, default=2)
    p_ask.add_argument("--no-cancel", action="store_true")
    p_ask.add_argument("--silent", action="store_true")

    p_pt = sub.add_parser("pick-tracker-account", help="Ask the user to pick a tracked PoA account via buttons")
    p_pt.add_argument("--question", default="📒 Pick a tracked PoA account:")
    p_pt.add_argument("--group", default=None)
    p_pt.add_argument("--limit", type=int, default=12)

    p_start = sub.add_parser("started", help="Notify user a process started")
    p_start.add_argument("--name", required=True)
    p_start.add_argument("--id", dest="proc_id", default="")
    p_start.add_argument("--details", default="")
    p_start.add_argument("--wallet", default="")
    p_start.add_argument("--model", default="")
    p_start.add_argument("--eta", default="")

    p_prog = sub.add_parser("progress", help="Send terse status + ETA progress update")
    p_prog.add_argument("--name", required=True)
    p_prog.add_argument("--done", type=int, required=True)
    p_prog.add_argument("--total", type=int, required=True)
    p_prog.add_argument("--step", default="")
    p_prog.add_argument("--eta", default="")
    p_prog.add_argument("--detail", default="")
    p_prog.add_argument("--loud", action="store_true")

    p_done = sub.add_parser("completed", help="Notify user a process succeeded")
    p_done.add_argument("--name", required=True)
    p_done.add_argument("--id", dest="proc_id", default="")
    p_done.add_argument("--summary", default="")
    p_done.add_argument("--receipt", default="")
    p_done.add_argument("--preset", default="post")

    p_inf = sub.add_parser("in-flight", help="Notify user a broadcast is UNKNOWN / in-flight (DO NOT RESEND)")
    p_inf.add_argument("--name", required=True)
    p_inf.add_argument("--id", dest="proc_id", default="")
    p_inf.add_argument("--state", default="BROADCAST_UNKNOWN")
    p_inf.add_argument("--details", default="")
    p_inf.add_argument(
        "--safety",
        default="🔒 DO NOT RESEND — watching in background.",
    )
    p_inf.add_argument("--preset", default="post")

    p_fail = sub.add_parser("failed", help="Notify user a process failed")
    p_fail.add_argument("--name", required=True)
    p_fail.add_argument("--id", dest="proc_id", default="")
    p_fail.add_argument("--step", default="")
    p_fail.add_argument("--code", default="")
    p_fail.add_argument("--reason", required=True)
    p_fail.add_argument("--safety", default="🛡️ 0 POA spent — safe to retry.")
    p_fail.add_argument("--preset", default="retry")

    args = parser.parse_args()
    if args.cmd == "buttons":
        res = send_preset(
            args.preset,
            text=args.text,
            custom_buttons=args.buttons,
            silent=args.silent,
            prefer_inline=not args.reply_kb,
        )
    elif args.cmd == "inline":
        res = send_inline(
            args.text or INLINE_DEFAULT_PROMPTS.get(args.preset, "Choose next step:"),
            INLINE_PRESETS[args.preset],
            silent=args.silent,
        )
    elif args.cmd == "ask-inline":
        res = ask_inline_buttons(
            args.question,
            args.options,
            cols=args.cols,
            include_cancel=not args.no_cancel,
            silent=args.silent,
        )
    elif args.cmd == "progress-card":
        res = send_or_edit_progress_card(
            args.text,
            inline_rows=INLINE_PRESETS[args.preset],
            force_new=args.new,
            silent=not args.loud,
        )
    elif args.cmd == "pill":
        res = send_draft_pill(args.text, draft_id=args.draft_id)
    elif args.cmd == "send":
        res = send_telegram(args.text, silent=args.silent)
    elif args.cmd == "banner":
        res = update_status_banner(
            section=args.section if not args.clear_section else None,
            headline=args.headline,
            detail=args.detail,
            severity=args.severity,
            clear_section=args.clear_section,
            force=args.force,
        )
    elif args.cmd == "ask":
        res = ask_question_buttons(
            args.question,
            args.options,
            cols=args.cols,
            include_cancel=not args.no_cancel,
            silent=args.silent,
        )
    elif args.cmd == "pick-tracker-account":
        res = pick_tracker_account_buttons(question=args.question, group=args.group, limit=args.limit)
    elif args.cmd == "started":
        res = notify_process_started(
            args.name, process_id=args.proc_id, details=args.details, wallet=args.wallet, model=args.model, eta=args.eta
        )
    elif args.cmd == "progress":
        res = notify_process_progress(
            args.name,
            done=args.done,
            total=args.total,
            step=args.step,
            eta=args.eta,
            detail=args.detail,
            silent=not args.loud,
        )
    elif args.cmd == "completed":
        res = notify_process_completed(
            args.name, process_id=args.proc_id, summary=args.summary, receipt=args.receipt, preset=args.preset
        )
    elif args.cmd == "in-flight":
        res = notify_process_in_flight(
            args.name,
            process_id=args.proc_id,
            state=args.state,
            details=args.details,
            safety_status=args.safety,
            preset=args.preset,
        )
    elif args.cmd == "failed":
        res = notify_process_failed(
            args.name,
            process_id=args.proc_id,
            step=args.step,
            error_code=args.code,
            reason=args.reason,
            safety_status=args.safety,
            preset=args.preset,
        )
    else:
        return 1
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") or res.get("skipped") else 2


if __name__ == "__main__":
    sys.exit(main())
