"""Reusable zero-LLM Hermes Telegram inline button plugin factory."""

from __future__ import annotations

import asyncio
import logging
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from . import confirm, jobs, notify, resume
from .config import KitConfig
from .http import atomic_write_json, redact_secrets, truncate_utf8

logger = logging.getLogger(__name__)

_STATUS_DIVIDER = "\n\n───\n"
POST_MUTATION_COOLDOWN_S = 2.0
HEARTBEAT_INTERVAL_S = 5.0

_STATIC_DIRECTIONS = {
    "probe_01": "Test small amount first",
    "step_by_step": "Run step-by-step",
    "launch_ready": "Launch ready items now",
    "wait_all": "Wait for remaining items",
    "safe_retry": "Safe retry",
    "skip_item": "Skip failing item and continue",
    "refresh_quote": "Refresh quote & re-check",
}


def _now_hms() -> str:
    return time.strftime("%H:%M:%S", time.localtime())


def _clean_base_text(raw_text: str) -> str:
    base = str(raw_text or "")
    if _STATUS_DIVIDER in base:
        base = base.split(_STATUS_DIVIDER, 1)[0]
    return base.rstrip()


def _with_status_footer(base_text: str, status_block: str, *, limit: int = 3800) -> str:
    cb = str(base_text or "").rstrip()
    cs = str(status_block or "").strip()
    if not cb:
        return cs[:limit]
    if not cs:
        return cb[:limit]
    avail = max(120, limit - len(_STATUS_DIVIDER) - len(cs))
    if len(cb) > avail:
        cb = cb[: avail - 1].rstrip() + "…"
    return f"{cb}{_STATUS_DIVIDER}{cs}"


def make_inline_plugin(
    cfg: KitConfig,
    *,
    script_dir: Optional[Path] = None,
    python_bin: Optional[str] = None,
    extra_handler: Optional[Callable[[str, Optional[Path]], Optional[Dict[str, Any]]]] = None,
):
    """
    Create `(register_fn, execute_action_fn)` for a scoped `<prefix>:*` Telegram inline plugin.

    Provides:
      - Fail-closed allowlist auth (`cfg.allowed_users()`)
      - Per-chat concurrency lock + 2s post-mutation mis-tap shield
      - Live `[⏳ Working...]` pill + 5s heartbeat + stamped result footer
      - Allowlisted staged approval execution (detached for background jobs)
      - Cooperative pause/resume/stop/discard controls with zero LLM tokens
    """
    p = cfg.callback_prefix
    mutating_prefixes = (
        f"{p}:confirm:",
        f"{p}:cancel",
        f"{p}:job:pause",
        f"{p}:job:resume",
        f"{p}:job:stop",
        f"{p}:job:discard",
    )
    presets = notify.build_inline_presets(p)
    in_flight: Dict[str, Dict[str, Any]] = {}
    last_mutation_done: Dict[str, Tuple[float, str]] = {}
    py = python_bin or sys.executable
    sdir = Path(script_dir) if script_dir else Path.cwd()

    def _describe(action: str) -> Dict[str, Any]:
        mut = action.startswith(mutating_prefixes)
        suffix = action[len(p) + 1 :] if action.startswith(f"{p}:") else action
        mapping = {
            "noop": ("Working", "⏳ Working...", "⏳ Still working — please wait."),
            "cancel": ("Cancelling", "⏳ Cancelling...", "⏳ Clearing pending approvals..."),
            "inspect": ("Loading Details", "⏳ Loading details...", "⏳ Loading pending approval details..."),
            "status": ("Refreshing ETA", "⏳ Checking live ETA...", "⏳ Checking active jobs & time left..."),
            "job:pause": ("Pausing Job", "⏳ Pausing...", "⏳ Setting cooperative pause flag..."),
            "job:resume": ("Resuming Job", "⏳ Resuming...", "⏳ Resuming interrupted job(s)..."),
            "job:stop": ("Stopping Job", "⏳ Stopping...", "⏳ Setting clean stop flag..."),
            "job:discard": ("Discarding Job", "⏳ Discarding...", "⏳ Clearing interrupted job ticket..."),
        }
        if suffix in mapping:
            short, pill, working = mapping[suffix]
            return {"short": short, "pill": pill, "working": working, "mutating": mut}
        if suffix.startswith("confirm:"):
            return {"short": "Executing", "pill": "⏳ Executing...", "working": "⏳ Running approved action — buttons locked...", "mutating": True}
        return {"short": "Saving Choice", "pill": "⏳ Recording choice...", "working": "⏳ Saving your choice...", "mutating": mut}

    def execute_action(action: str, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
        if extra_handler is not None:
            custom = extra_handler(action, state_dir)
            if custom is not None:
                return custom
        if not action.startswith(f"{p}:"):
            return {"ok": False, "mode": "restore", "toast": "Ignored action"}
        suffix = action[len(p) + 1 :]

        if suffix == "noop":
            return {"ok": True, "mode": "noop", "toast": "⏳ Still working — please wait."}

        if suffix == "cancel":
            n = confirm.cancel_all(cfg, state_dir=state_dir)
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Cancelled",
                "text": f"❌ Cancelled ({_now_hms()}) — cleared {n} pending approval(s).",
                "inline_rows": None,
            }

        if suffix == "inspect":
            items = confirm.list_pending_actions(cfg, state_dir=state_dir)
            if not items:
                toks = confirm.list_pending(cfg, state_dir=state_dir).get("pending") or []
                if not toks:
                    return {
                        "ok": True,
                        "mode": "reply",
                        "toast": "No pending approvals",
                        "text": "ℹ️ No pending approvals right now.",
                        "inline_rows": presets["approval-expired"],
                    }
                t = toks[0]
                return {
                    "ok": True,
                    "mode": "reply",
                    "toast": "Details shown",
                    "text": f"🔍 Pending Approval\n• {t.get('summary') or t.get('op')}\n• Expires in {t.get('expires_in_s', 0)}s",
                    "inline_rows": None,
                }
            it = items[0]
            lines = ["🔍 Pending Approval Details", f"• Action: {it.get('summary') or it.get('op')}"]
            if it.get("actor"):
                lines.append(f"• Actor: {it['actor']}")
            if it.get("amount"):
                lines.append(f"• Amount: {it['amount']}")
            lines.append(f"• Expires in {it.get('expires_in_s', 0)}s")
            return {"ok": True, "mode": "reply", "toast": "Details shown", "text": "\n".join(lines), "inline_rows": None}

        if suffix == "status":
            snap = jobs.collect_live_snapshot(cfg, state_dir=state_dir)
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": False,
                "toast": "Status updated",
                "text": f"{jobs.format_jobs_card(snap)}\nUpdated {_now_hms()}",
                "inline_rows": notify.recommend_inline_rows(cfg, snap),
            }

        if suffix == "job:pause":
            jobs.set_job_control(cfg, "pause", reason="telegram_inline", state_dir=state_dir)
            snap = jobs.collect_live_snapshot(cfg, state_dir=state_dir)
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": False,
                "toast": "Pause requested",
                "text": f"{jobs.format_jobs_card(snap)}\n• Pauses cleanly after the current step.",
                "inline_rows": presets["job-paused"],
            }

        if suffix == "job:stop":
            jobs.set_job_control(cfg, "stop", reason="telegram_inline", state_dir=state_dir)
            snap = jobs.collect_live_snapshot(cfg, state_dir=state_dir)
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": False,
                "toast": "Stop requested",
                "text": f"{jobs.format_jobs_card(snap)}\n• Stopping cleanly after the current step.",
                "inline_rows": presets["job-interrupted"],
            }

        if suffix == "job:resume":
            jobs.set_job_control(cfg, "run", state_dir=state_dir)
            res = resume.resume_interrupted_jobs(cfg, script_dir=sdir, python_bin=py, state_dir=state_dir)
            cnt = int(res.get("resumed_count") or 0)
            msg = f"▶️ Resumed {cnt} job(s) ({_now_hms()})." if cnt > 0 else f"ℹ️ Pause cleared ({_now_hms()})."
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": False,
                "toast": "Resumed" if cnt > 0 else "Pause cleared",
                "text": msg,
                "inline_rows": presets["job-running"] if cnt > 0 else presets["post"],
            }

        if suffix == "job:discard":
            info = resume.list_resumable_jobs(cfg, state_dir=state_dir)
            discarded = sum(1 for it in info["interrupted"] if resume.cancel_resumable_job(cfg, str(it["job_id"]), state_dir=state_dir))
            jobs.set_job_control(cfg, "run", state_dir=state_dir)
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": True,
                "toast": f"Discarded {discarded}",
                "text": f"🗑️ Discarded {discarded} interrupted job(s) ({_now_hms()}).",
                "inline_rows": presets["post"],
            }

        if suffix.startswith("confirm:"):
            hint = suffix.split(":", 1)[1].strip()
            rec = confirm.load_latest_pending_action(cfg, kind=hint, state_dir=state_dir) or confirm.load_latest_pending_action(cfg, kind="any", state_dir=state_dir)
            if not rec:
                return {
                    "ok": False,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": "Approval expired",
                    "text": f"⌛ Approval expired ({_now_hms()}) — nothing was run.",
                    "inline_rows": presets["approval-expired"],
                }
            script_name = str(rec.get("script") or "")
            if not script_name or script_name not in cfg.allowed_staged_scripts:
                return {
                    "ok": False,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": "Blocked script",
                    "text": "❌ Refused to run non-allowlisted script.",
                    "inline_rows": None,
                }
            script_path = sdir / script_name
            argv = [str(a) for a in (rec.get("argv") or []) if a != "--dry-run"]
            if "--confirm" not in argv:
                argv.extend(["--confirm", str(rec.get("token") or "")])
            aid = str(rec.get("action_id") or "")
            confirm.pop_pending_action(cfg, aid, state_dir=state_dir)
            if rec.get("background"):
                pid = resume.launch_detached(
                    [py, str(script_path)] + argv,
                    log_file=resume.resume_logs_dir(cfg, state_dir) / f"inline_{aid}.log",
                    unit_name=f"{p}-inline-{aid}",
                )
                return {
                    "ok": True,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": "Launched!",
                    "text": f"▶️ Launched ({_now_hms()}) — running in background (pid {pid}).",
                    "inline_rows": presets["job-running"],
                }
            try:
                proc = subprocess.run([py, str(script_path)] + argv, capture_output=True, text=True, timeout=180)
                if proc.returncode == 0:
                    return {
                        "ok": True,
                        "mode": "edit",
                        "preserve_context": True,
                        "toast": "✅ Done!",
                        "text": f"✅ Completed ({_now_hms()}) — {rec.get('summary') or rec.get('op')}.",
                        "inline_rows": presets["post"],
                    }
                tail = redact_secrets((proc.stderr or proc.stdout or "").strip())[-220:]
                return {
                    "ok": False,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": "Stopped",
                    "text": f"❌ Stopped ({_now_hms()}) — {tail or 'check status for details.'}",
                    "inline_rows": presets["retry"],
                }
            except subprocess.TimeoutExpired:
                return {
                    "ok": False,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": "Still running",
                    "text": f"⏳ Still running ({_now_hms()}) — check status shortly.",
                    "inline_rows": presets["job-running"],
                }

        if suffix.startswith("dir_static:"):
            code = suffix.split(":", 1)[1].strip()
            lbl = _STATIC_DIRECTIONS.get(code, code)
            atomic_write_json((state_dir or cfg.ensure_state_dir()) / "last_direction.json", {"label": lbl, "code": code, "selected_at": int(time.time())})
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": True,
                "toast": f"Selected: {lbl}",
                "text": f"✅ Selected ({_now_hms()}): {lbl}",
                "inline_rows": presets["job-paused"] if code == "wait_all" else presets["post"],
            }

        if suffix.startswith("dir:"):
            cid = suffix.split(":", 1)[1].strip()
            lbl = notify.resolve_direction_choice(cfg, cid, state_dir=state_dir) or "choice"
            atomic_write_json((state_dir or cfg.ensure_state_dir()) / "last_direction.json", {"label": lbl, "code": cid, "selected_at": int(time.time())})
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": True,
                "toast": f"Selected: {lbl[:32]}",
                "text": f"✅ Selected ({_now_hms()}): {lbl}",
                "inline_rows": None,
            }

        return {"ok": False, "mode": "restore", "toast": f"Unknown button: {action}"}

    def _to_ptb_markup(rows: Any):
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
                    btns.append(InlineKeyboardButton(text=txt, callback_data=truncate_utf8(str(b["callback_data"]), 64)))
            if btns:
                kb_rows.append(btns)
        return InlineKeyboardMarkup(kb_rows) if kb_rows else None

    def _is_authorized(update: Any) -> bool:
        allowed = cfg.allowed_users()
        if not allowed:
            return False
        uid = str(getattr(getattr(update, "effective_user", None), "id", "") or "")
        cid = str(getattr(getattr(update, "effective_chat", None), "id", "") or "")
        return (uid in allowed) or (cid in allowed)

    def _wire(app: Any, adapter: Any = None) -> None:
        flag = f"_htk_wired_{p}"
        if getattr(app, flag, False):
            return
        try:
            setattr(app, flag, True)
        except Exception:
            pass
        from telegram.ext import ApplicationHandlerStop, CallbackQueryHandler

        async def _safe_answer(query: Any, text: str, *, show_alert: bool = False) -> None:
            try:
                await query.answer(text[:190], show_alert=show_alert)
            except Exception as exc:
                logger.debug("[%s-inline] query.answer ignored (%s)", cfg.app_name, exc)

        async def _on_callback(update: Any, context: Any) -> None:
            query = getattr(update, "callback_query", None)
            if not query or not getattr(query, "data", None):
                return
            data = str(query.data)
            if not data.startswith(f"{p}:"):
                return
            if not _is_authorized(update):
                await _safe_answer(query, "Unauthorized.", show_alert=True)
                raise ApplicationHandlerStop
            if data == f"{p}:noop":
                await _safe_answer(query, "⏳ Still working — please wait.", show_alert=False)
                raise ApplicationHandlerStop

            msg = getattr(query, "message", None)
            cid = str(getattr(msg, "chat_id", "") or getattr(getattr(update, "effective_chat", None), "id", ""))
            info = _describe(data)

            active = in_flight.get(cid)
            if active is not None:
                el = max(1, int(time.monotonic() - float(active["started_at"])))
                await _safe_answer(query, f"⏳ Busy ({el}s): {active['label']} — wait a moment!", show_alert=False)
                raise ApplicationHandlerStop
            if info["mutating"] and cid in last_mutation_done:
                done_ts, prev_lbl = last_mutation_done[cid]
                if (time.monotonic() - done_ts) < POST_MUTATION_COOLDOWN_S:
                    await _safe_answer(query, f"✅ '{prev_lbl}' just finished — wait 2s.", show_alert=False)
                    raise ApplicationHandlerStop

            started = time.monotonic()
            in_flight[cid] = {"action": data, "label": info["short"], "started_at": started}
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
                            logger.debug("[%s-inline] edit skipped: %s", cfg.app_name, exc)

            async def _heartbeat() -> None:
                while not done_evt.is_set():
                    try:
                        await asyncio.wait_for(done_evt.wait(), timeout=HEARTBEAT_INTERVAL_S)
                        break
                    except asyncio.TimeoutError:
                        el = max(1, int(time.monotonic() - started))
                        pill = _to_ptb_markup([[{"text": f"⏳ {info['short']} ({el}s)...", "callback_data": f"{p}:noop"}]])
                        await _safe_edit(_with_status_footer(base_clean, f"⏳ {info['short']} ({el}s) — please wait..."), pill)

            try:
                await _safe_answer(query, info["pill"][:180], show_alert=False)
                if msg is not None and orig_text and info["mutating"]:
                    pill = _to_ptb_markup([[{"text": info["pill"], "callback_data": f"{p}:noop"}]])
                    await _safe_edit(_with_status_footer(base_clean, info["working"]), pill)
                    hb_task = asyncio.create_task(_heartbeat())
                res = await asyncio.to_thread(execute_action, data)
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
                        body = str(res.get("text") or "Done.")
                        txt = _with_status_footer(base_clean, body) if (res.get("preserve_context") and base_clean) else body
                        await query.edit_message_text(text=txt[:3800], reply_markup=markup, disable_web_page_preview=True)
                    elif mode == "reply" and msg is not None:
                        await msg.reply_text(str(res.get("text") or "Done.")[:3800], reply_markup=markup, disable_web_page_preview=True)
            except Exception as exc:
                done_evt.set()
                if hb_task is not None:
                    hb_task.cancel()
                    try:
                        await hb_task
                    except BaseException:
                        pass
                logger.error("[%s-inline] Callback %s failed: %s", cfg.app_name, data, redact_secrets(str(exc)), exc_info=True)
                if msg is not None:
                    try:
                        await msg.reply_text(f"⚠️ Stopped ({_now_hms()}) — {redact_secrets(str(exc))[:180]}")
                    except Exception:
                        pass
            finally:
                done_evt.set()
                in_flight.pop(cid, None)
                if info["mutating"]:
                    last_mutation_done[cid] = (time.monotonic(), info["short"])
            raise ApplicationHandlerStop

        app.add_handler(CallbackQueryHandler(_on_callback, pattern=rf"^{p}:"))
        logger.warning("[%s-inline] Wired Telegram %s:* handler (adapter=%s).", cfg.app_name, p, getattr(adapter, "name", type(adapter).__name__))

    def register(ctx: Any) -> None:
        ctx.register_telegram_handler(_wire)

    return register, execute_action
