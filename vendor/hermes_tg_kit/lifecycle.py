"""Explicit process lifecycle notifiers, bare-post suppression & banner priority helpers.

Ported from poa-domains-agent/bin/poa_notify.py and clawndo/bin/clawndo_notify.py.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import KitConfig
from .formatters import short_id
from .http import redact_secrets
from .notify import build_inline_presets, send_inline


def send_preset_safe(
    cfg: KitConfig,
    preset: str,
    *,
    text: str = "",
    silent: bool = False,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Send a preset inline card while suppressing orphan bare `post` calls with empty text."""
    clean = str(text or "").strip()
    if preset == "post" and not clean:
        return {
            "ok": True,
            "skipped": True,
            "reason": "Skipped bare 'post' call without text (prevents orphan 'What next?' spam).",
        }
    presets = build_inline_presets(cfg.callback_prefix)
    if preset not in presets:
        return {"ok": False, "error": f"Unknown preset: {preset}", "available": sorted(presets.keys())}
    return send_inline(
        cfg,
        clean or "Choose next step:",
        inline_rows=presets[preset],
        silent=silent,
        bot_token=bot_token,
        chat_id=chat_id,
    )


def notify_started(
    cfg: KitConfig,
    process_name: str,
    *,
    details: str = "",
    actor: str = "",
    eta: str = "",
    silent: bool = False,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    head = f"▶️ {process_name}" + (f" ({actor})" if actor else "")
    if eta:
        head += f" · {eta}"
    lines = [head]
    if details:
        lines.append(redact_secrets(details))
    return send_inline(cfg, "\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def notify_progress(
    cfg: KitConfig,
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
    head = f"⏳ {process_name}: {int(done)}/{int(total)}"
    if step:
        head += f" ({step})"
    if eta:
        head += f" · {eta}"
    lines = [head]
    if detail:
        lines.append(redact_secrets(detail))
    return send_inline(cfg, "\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def notify_completed(
    cfg: KitConfig,
    process_name: str,
    *,
    process_id: str = "",
    summary: str = "",
    receipt: str = "",
    preset: str = "post",
    silent: bool = False,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    lines = [f"✅ {process_name}" + (f" — {redact_secrets(summary)}" if summary else "")]
    if receipt:
        lines.append(f"Ref: {redact_secrets(receipt)}")
    elif process_id:
        lines.append(f"Ref: {short_id(process_id)}")
    return send_preset_safe(cfg, preset, text="\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def notify_in_flight(
    cfg: KitConfig,
    process_name: str,
    *,
    details: str = "",
    safety_status: str = "🔒 DO NOT RESEND — tracking automatically.",
    preset: str = "post",
    silent: bool = False,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    lines = [f"🟡 {process_name} — in-flight (waiting for confirmation)"]
    if details:
        lines.append(redact_secrets(details))
    lines.append(safety_status)
    return send_preset_safe(cfg, preset, text="\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def notify_failed(
    cfg: KitConfig,
    process_name: str,
    *,
    step: str = "",
    error_code: str = "",
    reason: str = "",
    safety_status: str = "🛡️ Safe to retry.",
    preset: str = "retry",
    silent: bool = False,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    tag = " · ".join(x for x in (step, error_code) if x)
    lines = [f"❌ {process_name}" + (f" ({tag})" if tag else "")]
    if reason:
        lines.append(redact_secrets(reason))
    if safety_status:
        lines.append(safety_status)
    return send_preset_safe(cfg, preset, text="\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def select_banner_headline(
    sections: Dict[str, Dict[str, Any]],
    *,
    priority_order: Sequence[str] = ("batch", "service", "network", "updates", "system"),
    default_headline: str = "🟢 All systems normal",
) -> Tuple[str, int]:
    """Select the single highest-severity headline respecting an explicit domain priority order."""
    best_hl = ""
    best_sev = -1
    ordered_keys: List[str] = list(priority_order) + [k for k in sorted(sections.keys()) if k not in priority_order]
    for key in ordered_keys:
        sec = sections.get(key)
        if not isinstance(sec, dict):
            continue
        hl = str(sec.get("headline") or "").strip()
        sev = int(sec.get("severity") or 0)
        if hl and sev > best_sev:
            best_sev = sev
            best_hl = hl
    if not best_hl:
        return default_headline, 0
    return best_hl, max(0, best_sev)
