"""
poa-domains-inline — Native Hermes Telegram Inline Button Plugin for `poa-domains`.

Registers a scoped `CallbackQueryHandler(pattern=r"^pda:")` ahead of Hermes core handlers
via `ctx.register_telegram_handler(...)` so inline approvals (`✅ Approve Spend`,
`✅ Approve Full Send`, `✅ Approve & Launch`, `🔑 Approve & Sign`, `✅ Approve Tracker Update`),
live ETA/progress cards (`🔄 Refresh ETA`, `⏸ Pause After Wave`, `▶️ Resume Now`, `⏹ Stop Job`),
and direction choices execute in an isolated subprocess (`bin/poa_inline_worker.py`) with:
  - ZERO `sys.modules` collisions across multiplexed bots in `hermes-gateway.service`
  - ZERO stale module caching after `poa_autoupdate.sh` updates `bin/*.py`
  - Explicit live state transitions (`[⏳ Working...]`, 5s elapsed heartbeat, stamped result)
  - Chat-wide concurrency lock + 2s post-mutation mis-tap shield (zero accidental double-taps)
  - Fail-closed `TELEGRAM_ALLOWED_USERS` authorization
  - ZERO LLM inference tokens on button taps
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

_STATUS_DIVIDER = "\n\n───\n"
POST_MUTATION_COOLDOWN_S = 2.0
HEARTBEAT_INTERVAL_S = 5.0
_MUTATING_PREFIXES = ("pda:confirm:", "pda:cancel", "pda:job:pause", "pda:job:resume", "pda:job:stop", "pda:job:discard")

_CHAT_IN_FLIGHT: Dict[str, Dict[str, Any]] = {}
_CHAT_LAST_MUTATION_DONE: Dict[str, Tuple[float, str]] = {}

_RETRY_INLINE_ROWS: List[List[Dict[str, str]]] = [
    [{"text": "🔄 Safe Retry", "callback_data": "pda:dir_static:safe_retry"}, {"text": "⏭️ Skip & Continue", "callback_data": "pda:dir_static:skip_item"}],
    [{"text": "📋 Check Status", "callback_data": "pda:status"}, {"text": "❌ Cancel", "callback_data": "pda:cancel"}],
]


def _repo_bin_dir() -> Path:
    custom = os.environ.get("POA_DOMAINS_REPO_DIR")
    if custom:
        cand = Path(custom).expanduser() / "bin"
        if (cand / "poa_domains_cli.py").exists():
            return cand
    resolved = Path(__file__).resolve()
    cand = resolved.parents[2] / "bin"
    if (cand / "poa_domains_cli.py").exists():
        return cand
    return Path.home() / "poa-domains-agent" / "bin"


def _python_bin() -> str:
    venv_py = Path.home() / ".hermes" / "hermes-agent" / "venv" / "bin" / "python"
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        return str(venv_py)
    return sys.executable


def _load_profile_env() -> Dict[str, str]:
    """Read auth env directly with zero imports from `bin/` (safe in multiplexed gateways)."""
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


def _to_ptb_markup(rows: Optional[List[List[Dict[str, str]]]]):
    if not rows:
        return None
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    kb_rows = []
    for row in rows:
        btns = []
        for b in row:
            txt = str(b.get("text") or "").strip()[:48]
            if not txt:
                continue
            if b.get("url"):
                btns.append(InlineKeyboardButton(text=txt, url=str(b["url"])))
            elif b.get("callback_data"):
                btns.append(InlineKeyboardButton(text=txt, callback_data=str(b["callback_data"])[:64]))
        if btns:
            kb_rows.append(btns)
    return InlineKeyboardMarkup(kb_rows) if kb_rows else None


def _allowed_users() -> Set[str]:
    env = _load_profile_env()
    allowed: Set[str] = set()
    for key in ("TELEGRAM_ALLOWED_USERS", "TELEGRAM_HOME_CHANNEL", "POA_DOMAINS_TG_CHAT_ID"):
        raw = str(env.get(key) or "")
        for tok in raw.split(","):
            s = tok.strip()
            if s:
                allowed.add(s)
    return allowed


def _is_authorized(update: Any) -> bool:
    allowed = _allowed_users()
    if not allowed:
        return False
    uid = str(getattr(getattr(update, "effective_user", None), "id", "") or "")
    cid = str(getattr(getattr(update, "effective_chat", None), "id", "") or "")
    return (uid in allowed) or (cid in allowed)


def _now_hms() -> str:
    return time.strftime("%H:%M:%S", time.localtime())


def _clean_base_text(raw_text: str) -> str:
    base = str(raw_text or "")
    if _STATUS_DIVIDER in base:
        base = base.split(_STATUS_DIVIDER, 1)[0]
    return base.rstrip()


def _with_status_footer(base_text: str, status_block: str, *, limit: int = 3800) -> str:
    clean_base = str(base_text or "").rstrip()
    clean_status = str(status_block or "").strip()
    if not clean_base:
        return clean_status[:limit]
    if not clean_status:
        return clean_base[:limit]
    avail = max(120, limit - len(_STATUS_DIVIDER) - len(clean_status))
    if len(clean_base) > avail:
        clean_base = clean_base[: avail - 1].rstrip() + "…"
    return f"{clean_base}{_STATUS_DIVIDER}{clean_status}"


def _describe_action(action: str) -> Dict[str, Any]:
    mutating = action.startswith(_MUTATING_PREFIXES)
    table = {
        "pda:noop": ("Working", "⏳ Working...", "⏳ Still working — please wait."),
        "pda:cancel": ("Cancelling", "⏳ Cancelling...", "⏳ Clearing pending approvals (0 POA moved)..."),
        "pda:inspect": ("Loading Details", "⏳ Loading details...", "⏳ Loading pending approval details..."),
        "pda:status": ("Refreshing ETA", "⏳ Checking live ETA...", "⏳ Checking live tasks, progress & time left..."),
        "pda:balances": ("Loading Balances", "⏳ Checking balances...", "⏳ Fetching live wallet & escrow balances..."),
        "pda:domains": ("Loading Domains", "⏳ Checking domains...", "⏳ Fetching owned domains..."),
        "pda:auctions": ("Loading Auctions", "⏳ Checking auctions...", "⏳ Fetching live auctions & listings..."),
        "pda:detect": ("Checking Deposits", "⏳ Checking deposits...", "⏳ Checking confirming escrow deposits..."),
        "pda:reconcile": ("Checking Orders", "⏳ Checking settlement...", "⏳ Checking closed listings & auto-settlement status (~3–10s)..."),
        "pda:site_check": ("Checking Domain Site", "⏳ Testing poadomains.link...", "⏳ Checking all key poadomains.link endpoints (~2–8s)..."),
        "pda:job:pause": ("Pausing Job", "⏳ Pausing after wave...", "⏳ Setting cooperative pause flag..."),
        "pda:job:resume": ("Resuming Job", "⏳ Resuming job...", "⏳ Resuming interrupted job from checkpoint..."),
        "pda:job:stop": ("Stopping Job", "⏳ Stopping job...", "⏳ Setting clean stop flag..."),
        "pda:job:discard": ("Discarding Job", "⏳ Discarding job...", "⏳ Clearing interrupted job ticket..."),
    }
    if action in table:
        short, pill, working = table[action]
        return {"short": short, "pill": pill, "working": working, "mutating": mutating}
    if action.startswith("pda:confirm:"):
        kind = action.split(":", 2)[2].strip()
        lbl = {
            "batch": "Launching Batch",
            "large": "Sending Large Transfer",
            "key": "Signing Action",
            "tracker": "Updating Tracker",
            "plan": "Running Plan",
        }.get(kind, "Executing Order")
        return {
            "short": lbl,
            "pill": f"⏳ {lbl}...",
            "working": f"⏳ {lbl} — buttons locked so nothing double-fires...",
            "mutating": True,
        }
    return {
        "short": "Saving Choice",
        "pill": "⏳ Recording choice...",
        "working": "⏳ Saving your choice...",
        "mutating": mutating,
    }


def _execute_pda_action(action: str, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Execute one `pda:*` callback in an isolated subprocess (zero `sys.modules` collisions)."""
    if action == "pda:noop":
        return {"ok": True, "mode": "noop", "toast": "⏳ Still working — please wait."}

    bin_dir = _repo_bin_dir()
    worker = bin_dir / "poa_inline_worker.py"
    cmd = [_python_bin(), str(worker), "--action", action]
    if state_dir is not None:
        cmd.extend(["--state-dir", str(state_dir)])

    env = dict(os.environ)
    env["PYTHONPATH"] = str(bin_dir)
    env["POA_DOMAINS_REPO_DIR"] = str(bin_dir.parent)
    if state_dir is not None:
        env["POA_DOMAINS_HOME"] = str(state_dir)

    timeout_s = 210 if action.startswith("pda:confirm:") else 60
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(bin_dir),
            env=env,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "mode": "reply",
            "toast": "Timed out — check status",
            "text": f"⏳ That action took too long ({_now_hms()}) — tap Check Status before retrying.",
            "inline_rows": _RETRY_INLINE_ROWS,
        }

    stdout_lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if proc.returncode == 0 and stdout_lines:
        try:
            payload = json.loads(stdout_lines[-1])
            if isinstance(payload, dict):
                detail = payload.pop("error_detail", None)
                if detail:
                    logger.error("[poa-domains-inline] Worker reported error for %s: %s", action, detail)
                return payload
        except json.JSONDecodeError as exc:
            logger.error("[poa-domains-inline] Invalid JSON from worker for %s: %s (out=%r)", action, exc, stdout_lines[-1][:200])
    else:
        err_log = (proc.stderr or proc.stdout or "").strip()[-400:]
        logger.error("[poa-domains-inline] Worker exit=%s for %s: %s", proc.returncode, action, err_log)

    return {
        "ok": False,
        "mode": "reply",
        "toast": "Couldn't complete action",
        "text": f"⚠️ Couldn't complete that button action ({_now_hms()}) — no POA was moved. Tap Check Status or retry.",
        "inline_rows": _RETRY_INLINE_ROWS,
    }


def _wire_pda_telegram(app: Any, adapter: Any = None) -> None:
    if getattr(app, "_poa_domains_inline_wired", False):
        return
    try:
        setattr(app, "_poa_domains_inline_wired", True)
    except Exception:
        pass
    from telegram.ext import ApplicationHandlerStop, CallbackQueryHandler

    async def _safe_answer(query: Any, text: str, *, show_alert: bool = False) -> None:
        try:
            await query.answer(text[:190], show_alert=show_alert)
        except Exception as exc:
            logger.debug("[poa-domains-inline] query.answer ignored (%s)", exc)

    async def _on_callback(update: Any, context: Any) -> None:
        query = getattr(update, "callback_query", None)
        if not query or not getattr(query, "data", None):
            return
        data = str(query.data)
        if not data.startswith("pda:"):
            return
        if not _is_authorized(update):
            await _safe_answer(query, "Unauthorized.", show_alert=True)
            raise ApplicationHandlerStop

        if data == "pda:noop":
            await _safe_answer(query, "⏳ Still working — please wait.", show_alert=False)
            raise ApplicationHandlerStop

        msg = getattr(query, "message", None)
        cid = str(getattr(msg, "chat_id", "") or getattr(getattr(update, "effective_chat", None), "id", ""))
        mid = int(getattr(msg, "message_id", 0) or 0)
        info = _describe_action(data)

        active = _CHAT_IN_FLIGHT.get(cid)
        if active is not None:
            el = max(1, int(time.monotonic() - float(active.get("started_at") or time.monotonic())))
            await _safe_answer(query, f"⏳ Busy ({el}s): {active.get('label', 'Action')} — wait a moment!", show_alert=False)
            raise ApplicationHandlerStop

        if info["mutating"] and cid in _CHAT_LAST_MUTATION_DONE:
            done_ts, prev_lbl = _CHAT_LAST_MUTATION_DONE[cid]
            if (time.monotonic() - done_ts) < POST_MUTATION_COOLDOWN_S:
                await _safe_answer(query, f"✅ '{prev_lbl}' just finished — wait 2s before next tap.", show_alert=False)
                raise ApplicationHandlerStop

        started_mono = time.monotonic()
        _CHAT_IN_FLIGHT[cid] = {"action": data, "label": info["short"], "message_id": mid, "started_at": started_mono}
        orig_text = str(getattr(msg, "text", None) or getattr(msg, "caption", None) or "") if msg is not None else ""
        orig_markup = getattr(msg, "reply_markup", None) if msg is not None else None
        base_clean = _clean_base_text(orig_text)
        edit_lock = asyncio.Lock()
        done_evt = asyncio.Event()
        hb_task: Optional[asyncio.Task] = None

        async def _safe_edit(text: str, markup: Any) -> None:
            if msg is None:
                return
            async with edit_lock:
                try:
                    await query.edit_message_text(text=text[:3800], reply_markup=markup, disable_web_page_preview=True)
                except Exception as exc:
                    if "message is not modified" not in str(exc).lower():
                        logger.debug("[poa-domains-inline] edit skipped: %s", exc)

        async def _heartbeat() -> None:
            while not done_evt.is_set():
                try:
                    await asyncio.wait_for(done_evt.wait(), timeout=HEARTBEAT_INTERVAL_S)
                    break
                except asyncio.TimeoutError:
                    el = max(1, int(time.monotonic() - started_mono))
                    hb_pill = _to_ptb_markup([[{"text": f"⏳ {info['short']} ({el}s)...", "callback_data": "pda:noop"}]])
                    await _safe_edit(_with_status_footer(base_clean, f"⏳ {info['short']} ({el}s) — please wait..."), hb_pill)

        try:
            await _safe_answer(query, info["pill"][:180], show_alert=False)
            if msg is not None and orig_text and info["mutating"]:
                lock_pill = _to_ptb_markup([[{"text": info["pill"], "callback_data": "pda:noop"}]])
                await _safe_edit(_with_status_footer(base_clean, info["working"]), lock_pill)
                hb_task = asyncio.create_task(_heartbeat())

            res = await asyncio.to_thread(_execute_pda_action, data)
            done_evt.set()
            if hb_task is not None:
                hb_task.cancel()
                try:
                    await hb_task
                except BaseException:
                    pass

            mode = res.get("mode") or "restore"
            markup = _to_ptb_markup(res.get("inline_rows"))
            async with edit_lock:
                if mode == "restore" and msg is not None:
                    await query.edit_message_text(text=orig_text[:3800], reply_markup=orig_markup, disable_web_page_preview=True)
                elif mode == "edit" and msg is not None:
                    final_body = str(res.get("text") or "Done.")
                    final_txt = _with_status_footer(base_clean, final_body) if (res.get("preserve_context") and base_clean) else final_body
                    await query.edit_message_text(text=final_txt[:3800], reply_markup=markup, disable_web_page_preview=True)
                elif mode == "reply" and msg is not None:
                    await msg.reply_text(str(res.get("text") or "Done.")[:3800], reply_markup=markup, disable_web_page_preview=True)
        except Exception as exc:
            done_evt.set()
            if hb_task is not None:
                hb_task.cancel()
            logger.error("[poa-domains-inline] Callback %s failed: %s", data, exc, exc_info=True)
            if msg is not None:
                try:
                    await msg.reply_text(
                        f"⚠️ Couldn't complete that button action ({_now_hms()}) — no POA was moved.",
                        reply_markup=_to_ptb_markup(_RETRY_INLINE_ROWS),
                    )
                except Exception:
                    pass
        finally:
            done_evt.set()
            _CHAT_IN_FLIGHT.pop(cid, None)
            if info["mutating"]:
                _CHAT_LAST_MUTATION_DONE[cid] = (time.monotonic(), info["short"])
        raise ApplicationHandlerStop

    app.add_handler(CallbackQueryHandler(_on_callback, pattern=r"^pda:"))
    logger.warning("[poa-domains-inline] Wired isolated Telegram pda:* inline handler (adapter=%s).", getattr(adapter, "name", type(adapter).__name__))


def register(ctx: Any) -> None:
    ctx.register_telegram_handler(_wire_pda_telegram)
