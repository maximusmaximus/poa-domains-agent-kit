"""Telegram Bot API UX helpers: pinned top status banner, live ETA card, draft pill, inline presets."""

from __future__ import annotations

import hashlib
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import KitConfig
from .http import (
    MAX_TG_LEN,
    atomic_write_json,
    chunk_text,
    http_request_json,
    read_json,
    redact_secrets,
    truncate_utf8,
    unescape_text,
)

_MISSING_MSG_MARKERS = (
    "message to edit not found",
    "message_id_invalid",
    "message can't be edited",
    "not found",
    "invalid",
)
_PROGRESS_CARD_MAX_AGE_S = 86400

INLINE_PRESET_SPECS: Dict[str, List[List[tuple[str, str]]]] = {
    "confirm-spend": [
        [("✅ Approve & Run", "{p}:confirm:spend"), ("🔍 Details", "{p}:inspect")],
        [("❌ Cancel", "{p}:cancel")],
    ],
    "confirm-large-spend": [
        [("✅ Approve Full", "{p}:confirm:large"), ("🧪 Test Small First", "{p}:dir_static:probe_01")],
        [("🔍 Details", "{p}:inspect"), ("❌ Cancel", "{p}:cancel")],
    ],
    "confirm-batch": [
        [("✅ Approve & Launch", "{p}:confirm:batch"), ("🪜 Step-by-Step", "{p}:dir_static:step_by_step")],
        [("🔍 Details", "{p}:inspect"), ("❌ Cancel", "{p}:cancel")],
    ],
    "confirm-key": [
        [("🔑 Approve & Sign", "{p}:confirm:key"), ("🔍 Details", "{p}:inspect")],
        [("❌ Cancel", "{p}:cancel")],
    ],
    "confirm-plan": [
        [("✅ Approve Plan", "{p}:confirm:plan"), ("🔍 Details", "{p}:inspect")],
        [("❌ Cancel", "{p}:cancel")],
    ],
    "job-running": [
        [("🔄 Refresh ETA", "{p}:status"), ("⏸ Pause After Wave", "{p}:job:pause")],
        [("⏹ Stop Job", "{p}:job:stop")],
    ],
    "job-paused": [
        [("▶️ Resume Now", "{p}:job:resume"), ("🔄 Refresh Status", "{p}:status")],
        [("⏹ Stop Job", "{p}:job:stop")],
    ],
    "job-interrupted": [
        [("▶️ Resume Job", "{p}:job:resume"), ("🔄 Refresh Status", "{p}:status")],
        [("🗑️ Discard Job", "{p}:job:discard")],
    ],
    "job-partial-ready": [
        [("▶️ Launch Ready Now", "{p}:dir_static:launch_ready"), ("⏳ Wait for Rest", "{p}:dir_static:wait_all")],
        [("🔄 Refresh Status", "{p}:status")],
    ],
    "job-failed": [
        [("🔁 Safe Retry", "{p}:dir_static:safe_retry"), ("⏭️ Skip & Continue", "{p}:dir_static:skip_item")],
        [("📋 Status", "{p}:status")],
    ],
    "retry": [
        [("🔁 Try Again", "{p}:dir_static:safe_retry"), ("📋 Status", "{p}:status")],
    ],
    "approval-expired": [
        [("🔄 Refresh Quote", "{p}:dir_static:refresh_quote"), ("📋 Status", "{p}:status")],
    ],
    "post": [
        [("🔄 Refresh Status", "{p}:status")],
    ],
}


def _sanitize_inline_rows(rows: List[List[Dict[str, str]]]) -> List[List[Dict[str, str]]]:
    clean_rows: List[List[Dict[str, str]]] = []
    for row in rows:
        btns: List[Dict[str, str]] = []
        for b in row:
            txt = unescape_text(str(b.get("text") or "")).strip()[:48]
            if not txt:
                continue
            if b.get("url") and str(b["url"]).startswith(("http://", "https://")):
                btns.append({"text": txt, "url": str(b["url"])})
            elif b.get("callback_data"):
                btns.append({"text": txt, "callback_data": truncate_utf8(str(b["callback_data"]), 64)})
        if btns:
            clean_rows.append(btns)
    return clean_rows


def _is_missing_message_error(resp: Dict[str, Any]) -> bool:
    err = f"{resp.get('description') or ''} {resp.get('error') or ''}".lower()
    return any(m in err for m in _MISSING_MSG_MARKERS)


def build_inline_presets(prefix: str = "htk") -> Dict[str, List[List[Dict[str, str]]]]:
    p = prefix.rstrip(":")
    out: Dict[str, List[List[Dict[str, str]]]] = {}
    for key, rows in INLINE_PRESET_SPECS.items():
        out[key] = [
            [{"text": text, "callback_data": truncate_utf8(cb.format(p=p), 64)} for text, cb in row]
            for row in rows
        ]
    return out


def recommend_inline_rows(cfg: KitConfig, snap: Dict[str, Any]) -> List[List[Dict[str, str]]]:
    presets = build_inline_presets(cfg.callback_prefix)
    st = str(snap.get("primary_state") or "idle")
    if st == "approval_needed":
        actions = snap.get("pending_actions") or []
        if actions:
            kind = str(actions[0].get("kind") or "spend")
            key = {
                "large": "confirm-large-spend",
                "batch": "confirm-batch",
                "key": "confirm-key",
                "plan": "confirm-plan",
            }.get(kind, "confirm-spend")
            return presets[key]
        return presets["confirm-spend"]
    if st == "interrupted":
        return presets["job-interrupted"]
    if st == "paused_hold":
        return presets["job-paused"]
    if st in ("running", "pausing"):
        return presets["job-running"]
    return presets["post"]


def _tg_call(
    cfg: KitConfig,
    method: str,
    payload: Dict[str, Any],
    *,
    bot_token: Optional[str] = None,
    timeout: int = 12,
    retries: int = 3,
) -> Dict[str, Any]:
    tok, _ = cfg.resolve_telegram_credentials(bot_token=bot_token)
    if not tok:
        return {"ok": False, "error": "Missing Telegram bot token"}
    url = f"https://api.telegram.org/bot{tok}/{method}"
    rc, data, _ = http_request_json("POST", url, body=payload, timeout=timeout, retries=retries, ipv4_failover=True)
    if isinstance(data, dict):
        if rc != 200 and "http_status" not in data:
            data = {**data, "http_status": rc}
        if not data.get("ok") and data.get("error"):
            data = {**data, "error": redact_secrets(str(data["error"]))}
        return data
    return {"ok": 200 <= rc < 300, "http_status": rc, "raw": redact_secrets(str(data))}


def _send_with_parse_fallback(
    cfg: KitConfig,
    method: str,
    payload: Dict[str, Any],
    *,
    bot_token: str,
    timeout: int = 12,
) -> Dict[str, Any]:
    res = _tg_call(cfg, method, payload, bot_token=bot_token, timeout=timeout)
    if res.get("ok") or not payload.get("parse_mode"):
        return res
    desc = str(res.get("description") or res.get("error") or "").lower()
    if int(res.get("http_status") or 0) == 400 and ("parse" in desc or "entit" in desc or "tag" in desc or "markdown" in desc):
        fallback = dict(payload)
        fallback.pop("parse_mode", None)
        return _tg_call(cfg, method, fallback, bot_token=bot_token, timeout=timeout)
    return res


def send_inline(
    cfg: KitConfig,
    text: str,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    *,
    silent: bool = False,
    parse_mode: Optional[str] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    tok, cid = cfg.resolve_telegram_credentials(bot_token=bot_token, chat_id=chat_id)
    if not tok or not cid:
        return {"ok": False, "error": "Missing Telegram bot token or chat ID"}
    clean_text = unescape_text(text)
    parts = chunk_text(clean_text, MAX_TG_LEN)
    clean_rows = _sanitize_inline_rows(inline_rows) if inline_rows else []
    last_resp: Dict[str, Any] = {"ok": False}
    for idx, part in enumerate(parts):
        body: Dict[str, Any] = {
            "chat_id": cid,
            "text": part,
            "disable_notification": bool(silent),
            "disable_web_page_preview": True,
        }
        if parse_mode:
            body["parse_mode"] = parse_mode
        if clean_rows and idx == len(parts) - 1:
            body["reply_markup"] = {"inline_keyboard": clean_rows}
        resp = _send_with_parse_fallback(cfg, "sendMessage", body, bot_token=tok)
        if not resp.get("ok"):
            return resp
        last_resp = resp
    return last_resp


def edit_inline(
    cfg: KitConfig,
    message_id: int,
    text: str,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    *,
    parse_mode: Optional[str] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    tok, cid = cfg.resolve_telegram_credentials(bot_token=bot_token, chat_id=chat_id)
    if not tok or not cid:
        return {"ok": False, "error": "Missing Telegram bot token or chat ID"}
    clean_text = unescape_text(text)[:MAX_TG_LEN]
    body: Dict[str, Any] = {
        "chat_id": cid,
        "message_id": int(message_id),
        "text": clean_text,
        "disable_web_page_preview": True,
    }
    if parse_mode:
        body["parse_mode"] = parse_mode
    if inline_rows is not None:
        body["reply_markup"] = {"inline_keyboard": _sanitize_inline_rows(inline_rows)}
    return _send_with_parse_fallback(cfg, "editMessageText", body, bot_token=tok)


def send_draft_pill(
    cfg: KitConfig,
    text: str,
    *,
    draft_id: Optional[int] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Send a transient Bot API 9.3+ `sendMessageDraft` pill, returning ok=False/fallback=True if unsupported."""
    tok, cid = cfg.resolve_telegram_credentials(bot_token=bot_token, chat_id=chat_id)
    if not tok or not cid:
        return {"ok": False, "draft": False, "error": "Missing Telegram bot token or chat ID"}
    did = int(draft_id) if draft_id is not None else ((int(time.time() * 1000) % 1_900_000_000) + 1)
    clean_text = unescape_text(text)[:200]
    res = _tg_call(
        cfg,
        "sendMessageDraft",
        {"chat_id": cid, "draft_id": did, "text": clean_text},
        bot_token=tok,
        timeout=6,
        retries=1,
    )
    if res.get("ok"):
        return {"ok": True, "draft": True, "draft_id": did}
    return {"ok": False, "draft": False, "fallback": True, "draft_id": did, "text": clean_text}


def _progress_card_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "live_progress_card.json"


def send_or_edit_progress_card(
    cfg: KitConfig,
    text: str,
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    force_new: bool = False,
    silent: bool = True,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Maintain ONE live ETA/control card in Telegram by editing it in-place (deduped by hash, rotated after 24h)."""
    tok, cid = cfg.resolve_telegram_credentials(bot_token=bot_token, chat_id=chat_id)
    if not tok or not cid:
        return {"ok": False, "error": "Missing Telegram bot token or chat ID"}
    clean_text = unescape_text(text)
    p = _progress_card_path(cfg, state_dir)
    state = read_json(p, {}) if not force_new else {}
    now_s = int(time.time())
    h = hashlib.sha256(f"{clean_text}|{inline_rows}".encode("utf-8")).hexdigest()[:16]
    mid = int(state.get("message_id") or 0) if isinstance(state, dict) else 0
    fresh_enough = (now_s - int(state.get("created_at") or 0)) < _PROGRESS_CARD_MAX_AGE_S if isinstance(state, dict) else False
    if not force_new and mid > 0 and fresh_enough and state.get("chat_id") == cid and state.get("last_hash") == h:
        return {"ok": True, "unchanged": True, "message_id": mid}
    if not force_new and mid > 0 and fresh_enough and state.get("chat_id") == cid:
        ed = edit_inline(cfg, mid, clean_text, inline_rows=inline_rows, bot_token=tok, chat_id=cid)
        if ed.get("ok") or "message is not modified" in str(ed.get("description") or "").lower():
            atomic_write_json(p, {
                "chat_id": cid,
                "message_id": mid,
                "created_at": int(state.get("created_at") or now_s),
                "updated_at": now_s,
                "last_hash": h,
            })
            return {"ok": True, "edited": True, "message_id": mid}
        # Only fall through to creating a new card when the prior message is actually gone/uneditable.
        if not _is_missing_message_error(ed):
            return ed
    sent = send_inline(cfg, clean_text, inline_rows=inline_rows, silent=silent, bot_token=tok, chat_id=cid)
    if not sent.get("ok"):
        return sent
    new_mid = int(((sent.get("result") or {}).get("message_id")) or 0)
    if new_mid:
        atomic_write_json(p, {
            "chat_id": cid,
            "message_id": new_mid,
            "created_at": now_s,
            "updated_at": now_s,
            "last_hash": h,
        })
    return {"ok": True, "created": True, "message_id": new_mid}


def _banner_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "status_banner.json"


def update_status_banner(
    cfg: KitConfig,
    *,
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
    Maintain ONE silent pinned top-of-chat status bar for platform/service/update health.
    Creates and silently pins once, then edits in-place only when rendered content changes.
    Only re-creates/re-pins when the existing banner message was deleted or became uneditable.
    """
    tok, cid = cfg.resolve_telegram_credentials(bot_token=bot_token, chat_id=chat_id)
    if not tok or not cid:
        return {"ok": False, "error": "Missing Telegram bot token or chat ID"}
    p = _banner_path(cfg, state_dir)
    state = read_json(p, {"sections": {}})
    if not isinstance(state, dict):
        state = {"sections": {}}
    sections: Dict[str, Any] = dict(state.get("sections") or {})
    if clear_section:
        sections.pop(clear_section, None)
    if section:
        if not headline and not detail:
            sections.pop(section, None)
        else:
            sections[section] = {
                "headline": unescape_text(headline).strip(),
                "detail": unescape_text(detail).strip(),
                "severity": int(severity),
                "ts": int(time.time()),
            }

    if not sections:
        body_text = "🟢 All systems normal"
    else:
        worst = max(sections.values(), key=lambda s: int((s or {}).get("severity") or 0))
        top_line = str((worst or {}).get("headline") or "").strip() or (
            "🟢 All systems normal" if int((worst or {}).get("severity") or 0) == 0 else "🟡 Status update"
        )
        lines = [top_line]
        for key in sorted(sections.keys()):
            det = str((sections[key] or {}).get("detail") or "").strip()
            if det:
                lines.append(f"• {key.title()}: {det}")
        body_text = unescape_text("\n".join(lines[:6]))

    content_hash = hashlib.sha256(body_text.encode("utf-8")).hexdigest()[:16]
    mid = int(state.get("message_id") or 0)
    if not force and mid > 0 and state.get("chat_id") == cid and state.get("last_content_hash") == content_hash:
        state["sections"] = sections
        atomic_write_json(p, state)
        return {"ok": True, "unchanged": True, "message_id": mid, "preview": body_text}

    rendered = f"{body_text}\nUpdated {time.strftime('%I:%M %p', time.localtime()).lstrip('0')}"
    if mid > 0 and state.get("chat_id") == cid:
        ed = _tg_call(
            cfg,
            "editMessageText",
            {"chat_id": cid, "message_id": mid, "text": rendered[:MAX_TG_LEN], "disable_web_page_preview": True},
            bot_token=tok,
        )
        if ed.get("ok") or "message is not modified" in str(ed.get("description") or "").lower():
            state.update({"sections": sections, "chat_id": cid, "last_content_hash": content_hash, "last_text": rendered, "updated_at": int(time.time())})
            atomic_write_json(p, state)
            return {"ok": True, "edited": True, "message_id": mid, "preview": rendered}
        if not _is_missing_message_error(ed):
            state["sections"] = sections
            atomic_write_json(p, state)
            return ed

    sent = _tg_call(
        cfg,
        "sendMessage",
        {"chat_id": cid, "text": rendered[:MAX_TG_LEN], "disable_notification": True, "disable_web_page_preview": True},
        bot_token=tok,
    )
    if not sent.get("ok"):
        return sent
    new_mid = int(((sent.get("result") or {}).get("message_id")) or 0)
    pinned = False
    if new_mid:
        pin = _tg_call(
            cfg,
            "pinChatMessage",
            {"chat_id": cid, "message_id": new_mid, "disable_notification": True},
            bot_token=tok,
        )
        pinned = bool(pin.get("ok"))
    state.update({
        "sections": sections,
        "chat_id": cid,
        "message_id": new_mid,
        "pinned": pinned,
        "last_content_hash": content_hash,
        "last_text": rendered,
        "updated_at": int(time.time()),
    })
    atomic_write_json(p, state)
    return {"ok": True, "created": True, "pinned": pinned, "message_id": new_mid, "preview": rendered}


def _direction_choices_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "direction_choices.json"


def _load_pruned_choices(p: Path, now: int) -> Dict[str, Any]:
    store = read_json(p, {})
    if not isinstance(store, dict):
        return {}
    return {k: v for k, v in store.items() if isinstance(v, dict) and int(v.get("expires_at") or 0) > now}


def register_direction_choice(
    cfg: KitConfig,
    label: str,
    *,
    ttl_s: int = 3600,
    state_dir: Optional[Path] = None,
) -> str:
    now = int(time.time())
    clean = unescape_text(label).strip()[:120]
    cid = secrets.token_hex(4)
    p = _direction_choices_path(cfg, state_dir)
    store = _load_pruned_choices(p, now)
    store[cid] = {"label": clean, "expires_at": now + max(60, int(ttl_s))}
    atomic_write_json(p, store)
    return cid


def resolve_direction_choice(cfg: KitConfig, choice_id: str, *, state_dir: Optional[Path] = None) -> Optional[str]:
    rec = (read_json(_direction_choices_path(cfg, state_dir), {}) or {}).get(str(choice_id or "").strip())
    if isinstance(rec, dict) and int(rec.get("expires_at") or 0) > int(time.time()):
        return str(rec.get("label") or "")
    return None


def ask_inline_buttons(
    cfg: KitConfig,
    question: str,
    options: List[str],
    *,
    cols: int = 2,
    ttl_s: int = 3600,
    include_cancel: bool = True,
    silent: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Send a question with dynamic inline callback buttons mapped via a single atomic direction_choices.json write."""
    now = int(time.time())
    exp = now + max(60, int(ttl_s))
    p = _direction_choices_path(cfg, state_dir)
    store = _load_pruned_choices(p, now)

    rows: List[List[Dict[str, str]]] = []
    cur_row: List[Dict[str, str]] = []
    width = max(1, min(3, int(cols)))
    changed = False
    for opt in options:
        lbl = unescape_text(opt).strip()[:120]
        if not lbl:
            continue
        cid = secrets.token_hex(4)
        store[cid] = {"label": lbl, "expires_at": exp}
        changed = True
        cur_row.append({"text": lbl[:40], "callback_data": truncate_utf8(f"{cfg.callback_prefix}:dir:{cid}", 64)})
        if len(cur_row) >= width:
            rows.append(cur_row)
            cur_row = []
    if cur_row:
        rows.append(cur_row)
    if changed:
        atomic_write_json(p, store)
    if include_cancel:
        rows.append([{"text": "❌ Cancel", "callback_data": truncate_utf8(f"{cfg.callback_prefix}:cancel", 64)}])
    return send_inline(cfg, question, inline_rows=rows, silent=silent, bot_token=bot_token, chat_id=chat_id)
