"""Bot chrome, persistent reply keyboards, snooze submenus, draft-pill keepalive & plugin UX helpers.

Ported from hermes-fleet-controller, sprayland-agent-kit, poaswap-agent-kit, and recursive-agentic-ci.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .config import KitConfig
from .notify import _tg_call

_TRANSIENT_CONFIRM_MARKERS = (
    "timed out",
    "timeout",
    "http 0",
    "http 429",
    "http 502",
    "http 503",
    "http 504",
    "temporarily",
    "connection reset",
    "connection refused",
    "remote end closed",
)


def setup_commands(
    cfg: KitConfig,
    commands: Sequence[Tuple[str, str]],
    *,
    bot_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Register Telegram slash commands autocomplete menu via `setMyCommands`."""
    payload_cmds = [
        {"command": str(cmd).lstrip("/").lower()[:32], "description": str(desc).strip()[:256]}
        for cmd, desc in commands
        if str(cmd).strip() and str(desc).strip()
    ]
    if not payload_cmds:
        return {"ok": False, "error": "No valid commands supplied"}
    return _tg_call(cfg, "setMyCommands", {"commands": payload_cmds}, bot_token=bot_token)


def setup_menu_button(
    cfg: KitConfig,
    *,
    menu_type: str = "commands",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Configure the Telegram chat menu button (default: native `commands` palette)."""
    payload: Dict[str, Any] = {"menu_button": {"type": str(menu_type or "commands")}}
    if chat_id:
        payload["chat_id"] = str(chat_id)
    return _tg_call(cfg, "setChatMenuButton", payload, bot_token=bot_token)


def build_reply_keyboard(
    rows: Sequence[Sequence[str]],
    *,
    is_persistent: bool = True,
    one_time_keyboard: bool = False,
    resize_keyboard: bool = True,
    input_field_placeholder: str = "",
) -> Dict[str, Any]:
    """Build a persistent mobile-friendly Kitchen Sink `ReplyKeyboardMarkup`."""
    markup: Dict[str, Any] = {
        "keyboard": [[{"text": str(label)} for label in row if str(label).strip()] for row in rows if row],
        "resize_keyboard": bool(resize_keyboard),
        "is_persistent": bool(is_persistent),
        "one_time_keyboard": bool(one_time_keyboard),
    }
    if input_field_placeholder:
        markup["input_field_placeholder"] = str(input_field_placeholder)[:64]
    return markup


def remove_keyboard_markup() -> Dict[str, Any]:
    """Return Telegram `ReplyKeyboardRemove` markup."""
    return {"remove_keyboard": True}


def _fmt_hours_label(hours: int) -> str:
    if hours % 168 == 0:
        w = hours // 168
        return f"+{w}w ({hours}h)"
    if hours % 24 == 0:
        d = hours // 24
        return f"+{d}d ({hours}h)"
    return f"+{hours}h"


def build_snooze_rows(
    prefix: str,
    item_id: str,
    *,
    durations_hours: Sequence[int] = (24, 72, 168),
    back_callback: Optional[str] = None,
) -> List[List[Dict[str, str]]]:
    """Build a compact inline snooze duration submenu (default +1d / +3d / +1w)."""
    p = prefix.rstrip(":")
    rows: List[List[Dict[str, str]]] = []
    cur: List[Dict[str, str]] = []
    for hrs in durations_hours:
        h = max(1, int(hrs))
        cur.append({
            "text": f"⏳ {_fmt_hours_label(h)}",
            "callback_data": f"{p}:snooze:{item_id}:{h}"[:64],
        })
        if len(cur) == 2:
            rows.append(cur)
            cur = []
    if cur:
        rows.append(cur)
    if back_callback:
        rows.append([{"text": "« Back", "callback_data": str(back_callback)[:64]}])
    return rows


def strip_tap_prompt(text: str) -> str:
    """Remove trailing 'Tap ✅ ...:' prompt lines before stamping a completed status footer."""
    lines = str(text or "").rstrip().splitlines()
    while lines and re.match(r"^\s*Tap\s+[✅🔑⚡📣].*:\s*$", lines[-1]):
        lines.pop()
    return "\n".join(lines).rstrip()


def matches_configured_bot(bot_username: str, configured_username: str = "") -> bool:
    """Return True if bot_username matches configured TELEGRAM_BOT_USERNAME (or none configured)."""
    want = (configured_username or os.environ.get("TELEGRAM_BOT_USERNAME") or "").strip().lstrip("@").lower()
    if not want or not bot_username:
        return True
    return str(bot_username).strip().lstrip("@").lower() == want


def is_retryable_confirm_error(
    code: str,
    err: str,
    parsed: Optional[Dict[str, Any]] = None,
    *,
    non_retryable_codes: Sequence[str] = (),
) -> bool:
    """Return True only for transient upstream/network errors (never irreversible broadcasts)."""
    c = str(code or "").strip().upper()
    if c in {str(x).upper() for x in non_retryable_codes}:
        return False
    if isinstance(parsed, dict) and parsed.get("retryable") is True:
        return True
    if c == "UPSTREAM_TIMEOUT":
        return True
    low = str(err or "").lower()
    return any(m in low for m in _TRANSIENT_CONFIRM_MARKERS)


async def push_status_pill(bot: Any, chat_id: int, draft_id: int, text: str) -> bool:
    """Best-effort Bot API 9.3+ `send_message_draft` push paired with typing indicator."""
    pushed = False
    try:
        if int(chat_id) > 0 and hasattr(bot, "send_message_draft"):
            await bot.send_message_draft(chat_id=int(chat_id), draft_id=int(draft_id), text=str(text)[:4000])
            pushed = True
    except Exception:
        pass
    try:
        await bot.send_chat_action(chat_id=int(chat_id), action="typing")
    except Exception:
        pass
    return pushed


async def finalize_pill_card(bot: Any, chat_id: int, status_msg: Any, text: str, reply_markup: Any = None) -> None:
    """Send final result card (dismissing any floating draft pill) and delete the temp status message."""
    try:
        await bot.send_message(
            chat_id=chat_id,
            text=text,
            reply_markup=reply_markup,
            disable_web_page_preview=True,
        )
        if status_msg is not None:
            try:
                await status_msg.delete()
            except Exception:
                pass
        return
    except Exception:
        pass
    if status_msg is not None:
        try:
            await status_msg.edit_text(text=text, reply_markup=reply_markup, disable_web_page_preview=True)
        except Exception:
            pass


async def run_with_draft_pill_keepalive(
    bot: Any,
    chat_id: int,
    pill_text: str,
    fn: Callable[..., Any],
    *args: Any,
    interval_s: float = 4.5,
    **kwargs: Any,
) -> Any:
    """Run blocking work in a worker thread while keeping Telegram's floating draft pill & typing alive."""
    draft_id = (int(time.time() * 1000) % 1_900_000_000) + 1
    await push_status_pill(bot, chat_id, draft_id, pill_text)

    async def _keepalive() -> None:
        try:
            while True:
                await asyncio.sleep(max(1.0, float(interval_s)))
                await push_status_pill(bot, chat_id, draft_id, pill_text)
        except asyncio.CancelledError:
            return

    ka_task = asyncio.create_task(_keepalive())
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    finally:
        ka_task.cancel()
        try:
            await ka_task
        except BaseException:
            pass
