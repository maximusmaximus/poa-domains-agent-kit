"""Alert deduplication and burst throttling engine (ported from hermes-fleet-controller).

Strips volatile runtime jitter (timestamps, dates, container IDs, IPv4 addresses, latencies,
memory figures, load averages, and pairing query tokens) before fingerprinting so repeated
identical health alerts are suppressed cleanly within a cooldown window.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import KitConfig
from .http import atomic_write_json, read_json, redact_secrets
from .notify import send_inline

DEFAULT_COOLDOWN_S = 21600  # 6 hours for identical status alerts
DEFAULT_RATE_LIMIT_S = 15   # 15s gap between automatic notifications
PRUNE_AFTER_S = 172800      # 48 hours


def normalize_content(text: str) -> str:
    """Strip ephemeral timestamps, IDs, IPs, latencies, memory jitter, and load averages."""
    norm = str(text or "")
    norm = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b", "<TIMESTAMP>", norm)
    norm = re.sub(
        r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d+.*?\d{4}\b",
        "<DATE>",
        norm,
        flags=re.I,
    )
    norm = re.sub(r"\b\d{4}-\d{2}-\d{2}\b", "<DATE>", norm)
    norm = re.sub(r"\b[0-9a-f]{12}\b", "<CID>", norm)
    norm = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<IP>", norm)
    norm = re.sub(r"\b\d+(?:\.\d+)?\s*ms\b", "<LATENCY>", norm, flags=re.I)
    norm = re.sub(r"\b\d+(?:\.\d+)?\s*(?:KB|MB|GB)\b", "<MEM>", norm, flags=re.I)
    norm = re.sub(r"load:\s*\d+\.\d+,\s*\d+\.\d+,\s*\d+\.\d+", "load: <LOAD>", norm, flags=re.I)
    norm = re.sub(r"\?key=[A-Za-z0-9_-]+", "?key=<KEY>", norm)
    norm = re.sub(r"\s+", " ", norm).strip()
    return norm


def compute_fingerprint(text: str) -> str:
    return hashlib.sha256(normalize_content(text).encode("utf-8")).hexdigest()


def dedup_state_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "notify_dedup_state.json"


def _load_state(path: Path) -> Dict[str, Any]:
    raw = read_json(path, None)
    if isinstance(raw, dict) and isinstance(raw.get("messages"), dict):
        return raw
    return {"last_sent_global": 0.0, "total_sent": 0, "total_suppressed": 0, "messages": {}}


def _save_state(path: Path, state: Dict[str, Any], now: float) -> None:
    pruned = {
        fp: rec
        for fp, rec in (state.get("messages") or {}).items()
        if isinstance(rec, dict) and (now - float(rec.get("last_sent") or 0.0)) < PRUNE_AFTER_S
    }
    state["messages"] = pruned
    atomic_write_json(path, state)


def send_deduped(
    cfg: KitConfig,
    message: str,
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    force: bool = False,
    cooldown_s: int = DEFAULT_COOLDOWN_S,
    rate_limit_s: int = DEFAULT_RATE_LIMIT_S,
    tag: str = "general",
    silent: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Send a Telegram alert unless suppressed by duplicate cooldown or global burst rate-limiting."""
    text = redact_secrets(str(message or "")).strip()
    if not text:
        return {"ok": True, "skipped": True, "reason": "empty"}

    cur_now = float(now if now is not None else time.time())
    p = dedup_state_path(cfg, state_dir)
    state = _load_state(p)
    fp = compute_fingerprint(text)
    info = dict(
        state["messages"].get(fp)
        or {
            "first_sent": 0.0,
            "last_sent": 0.0,
            "suppressed_count": 0,
            "sample": text[:120].replace("\n", " "),
            "tag": tag or "general",
        }
    )

    last_same = float(info.get("last_sent") or 0.0)
    last_global = float(state.get("last_sent_global") or 0.0)

    if not force and last_same > 0 and (cur_now - last_same) < max(0, int(cooldown_s)):
        info["suppressed_count"] = int(info.get("suppressed_count") or 0) + 1
        state["total_suppressed"] = int(state.get("total_suppressed") or 0) + 1
        state["messages"][fp] = info
        _save_state(p, state, cur_now)
        return {
            "ok": True,
            "suppressed": True,
            "reason": "cooldown",
            "fingerprint": fp[:8],
            "suppressed_count": info["suppressed_count"],
            "cooldown_remaining_s": max(0, int(cooldown_s - (cur_now - last_same))),
        }

    if not force and last_global > 0 and (cur_now - last_global) < max(0, int(rate_limit_s)):
        info["suppressed_count"] = int(info.get("suppressed_count") or 0) + 1
        state["total_suppressed"] = int(state.get("total_suppressed") or 0) + 1
        state["messages"][fp] = info
        _save_state(p, state, cur_now)
        return {
            "ok": True,
            "suppressed": True,
            "reason": "rate_limit",
            "fingerprint": fp[:8],
            "suppressed_count": info["suppressed_count"],
            "retry_after_s": max(0, int(rate_limit_s - (cur_now - last_global))),
        }

    prior = int(info.get("suppressed_count") or 0)
    outbound = f"{text}\n\n(ℹ️ {prior} duplicate status updates suppressed)" if prior > 1 else text
    resp = send_inline(
        cfg,
        outbound,
        inline_rows=inline_rows,
        silent=silent,
        bot_token=bot_token,
        chat_id=chat_id,
    )
    if not resp.get("ok"):
        return {**resp, "fingerprint": fp[:8], "suppressed": False}

    state["last_sent_global"] = cur_now
    state["total_sent"] = int(state.get("total_sent") or 0) + 1
    info["last_sent"] = cur_now
    if not info.get("first_sent"):
        info["first_sent"] = cur_now
    info["suppressed_count"] = 0
    info["sample"] = text[:120].replace("\n", " ")
    info["tag"] = tag or "general"
    state["messages"][fp] = info
    _save_state(p, state, cur_now)
    return {
        "ok": True,
        "delivered": True,
        "fingerprint": fp[:8],
        "suppressed_prior": prior,
        "telegram": resp,
    }


def dedup_status(cfg: KitConfig, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    state = _load_state(dedup_state_path(cfg, state_dir))
    return {
        "ok": True,
        "total_sent": int(state.get("total_sent") or 0),
        "total_suppressed": int(state.get("total_suppressed") or 0),
        "tracked_hashes": len(state.get("messages") or {}),
        "messages": state.get("messages") or {},
    }


def reset_dedup(cfg: KitConfig, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = dedup_state_path(cfg, state_dir)
    if p.exists():
        p.unlink()
    return {"ok": True, "reset": True}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="hermes-tg-kit alert deduplicator & throttler")
    parser.add_argument("--app", default="agent")
    parser.add_argument("--prefix", default="htk")
    parser.add_argument("--state-dir", default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_send = sub.add_parser("send", help="Send a deduplicated alert (message arg or stdin)")
    p_send.add_argument("message", nargs="?", default="")
    p_send.add_argument("--force", "-f", action="store_true")
    p_send.add_argument("--cooldown", "-c", type=int, default=DEFAULT_COOLDOWN_S)
    p_send.add_argument("--rate-limit", "-r", type=int, default=DEFAULT_RATE_LIMIT_S)
    p_send.add_argument("--tag", "-t", default="general")
    p_send.add_argument("--silent", action="store_true")

    sub.add_parser("status", help="Show deduplication stats")
    sub.add_parser("reset", help="Clear deduplication state cache")

    args = parser.parse_args(argv)
    cfg = KitConfig(
        app_name=args.app,
        callback_prefix=args.prefix,
        token_prefix=f"{args.prefix}1_",
        state_dir=Path(args.state_dir) if args.state_dir else KitConfig().state_dir,
    )
    if args.cmd == "status":
        print(json.dumps(dedup_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        print(json.dumps(reset_dedup(cfg), indent=2))
        return 0
    msg = args.message or (sys.stdin.read() if not sys.stdin.isatty() else "")
    res = send_deduped(
        cfg,
        msg,
        force=args.force,
        cooldown_s=args.cooldown,
        rate_limit_s=args.rate_limit,
        tag=args.tag,
        silent=args.silent,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
