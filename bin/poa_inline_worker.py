#!/usr/bin/env python3
"""
poa_inline_worker.py — Isolated subprocess executor for `poa-domains-inline` (`pda:*`).

Runs in a clean Python interpreter whose `sys.path[0]` is strictly `poa-domains-agent/bin`
so sibling bots sharing `hermes-gateway.service` (e.g. `poaswap-agent`, `sprayland`) can
NEVER pollute `sys.modules["poa_confirm"]` or any other colliding `poa_*` module.

Stdout contract: emits exactly ONE JSON object to real `sys.__stdout__`.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_BIN_DIR = Path(__file__).resolve().parent
if str(_BIN_DIR) != (sys.path[0] if sys.path else ""):
    if str(_BIN_DIR) in sys.path:
        sys.path.remove(str(_BIN_DIR))
    sys.path.insert(0, str(_BIN_DIR))

import poa_confirm
import poa_domains_cli
import poa_jobs
import poa_notify
import poa_resume

_STATIC_DIRECTIONS = {
    "probe_01": "Send 0.1 POA test first",
    "step_by_step": "Run step-by-step",
    "launch_ready": "Launch ready items now",
    "wait_all": "Wait for remaining items to settle",
    "safe_retry": "Safe retry",
    "skip_item": "Skip failing item and continue",
    "refresh_quote": "Refresh quote & re-check",
}


def _now_hms() -> str:
    return time.strftime("%H:%M:%S", time.localtime())


def _python_bin() -> str:
    venv_py = Path.home() / ".hermes" / "hermes-agent" / "venv" / "bin" / "python"
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        return str(venv_py)
    return sys.executable


def _clean_subprocess_env(state_dir: Optional[Path] = None) -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_BIN_DIR)
    env["POA_DOMAINS_REPO_DIR"] = str(_BIN_DIR.parent)
    if state_dir is not None:
        env["POA_DOMAINS_HOME"] = str(state_dir)
    return env


def _run_captured(fn, *args, **kwargs) -> Tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return int(rc or 0), buf.getvalue().strip()


def _friendly_inline_error(exc_or_msg: Any) -> str:
    """Translate raw Python/protocol errors into concise plain-English messages."""
    raw = str(exc_or_msg or "").strip()
    low = raw.lower()
    if "escrow_protocol_changed" in low or "escrow_node_chain" in low:
        return "Store checkout is paused pending a registry update. No POA was moved."
    if "escrow_network_held" in low or "network_held" in low:
        return "The network is briefly catching up. Wait a minute and retry — no POA was moved."
    if "escrow_schema_precheck" in low and "detect" in low:
        return "Deposit check needed both the intent ID and transaction ID."
    if "escrow_title_reserved" in low:
        return "That domain already has an active listing or hold."
    if "cannot import name" in low or "modulenotfounderror" in low or "importerror" in low:
        return "A bot helper had a version mismatch while running that button. No POA was moved."
    if "timed out" in low or "timeout" in low:
        return "That check took too long to reply. Tap Refresh ETA before retrying."
    if not raw:
        return "Couldn't complete that button action right now. No POA was moved."
    first = raw.splitlines()[-1].strip()
    return first[:180]


def _launch_staged_background(
    script_path: Path,
    full_argv: List[str],
    action_id: str,
    *,
    state_dir: Optional[Path] = None,
) -> int:
    sdir = state_dir or poa_confirm.get_state_dir()
    log_dir = sdir / "resume_queue" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"inline_{action_id}.log"
    py_cmd = [_python_bin(), str(script_path)] + full_argv
    launch_cmd = py_cmd
    if sys.platform.startswith("linux") and shutil.which("systemd-run"):
        chk = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True)
        if chk.returncode in (0, 1) and chk.stdout.strip() in ("running", "degraded", "starting"):
            launch_cmd = [
                "systemd-run", "--user", "--scope", "--quiet",
                f"--unit=poa-inline-{action_id}", "--",
            ] + py_cmd
    with open(log_file, "ab") as lf:
        proc = subprocess.Popen(
            launch_cmd,
            stdout=lf,
            stderr=lf,
            stdin=subprocess.DEVNULL,
            cwd=str(_BIN_DIR),
            env=_clean_subprocess_env(state_dir),
            start_new_session=True,
        )
    return int(proc.pid)


def _record_last_direction(label: str, code: str = "", *, state_dir: Optional[Path] = None) -> None:
    sdir = state_dir or poa_confirm.get_state_dir()
    p = sdir / "last_direction.json"
    rec = {"label": label, "code": code, "selected_at": int(time.time())}
    try:
        p.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        os.chmod(p, 0o600)
    except Exception:
        pass


def execute_pda_action(action: str, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Execute one `pda:*` inline callback inside an isolated module environment."""
    if action == "pda:noop":
        return {"ok": True, "mode": "noop", "toast": "⏳ Still working — please wait."}

    if action == "pda:cancel":
        n = poa_confirm.cancel_all(state_dir=state_dir)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": "Cancelled — 0 POA moved",
            "text": f"❌ Cancelled ({_now_hms()}) — cleared {n} pending approval(s). No POA was moved.",
            "inline_rows": None,
        }

    if action == "pda:inspect":
        items = poa_confirm.list_pending_actions(state_dir=state_dir)
        if not items:
            toks = poa_confirm.list_pending(state_dir=state_dir).get("pending") or []
            if not toks:
                return {
                    "ok": True,
                    "mode": "reply",
                    "toast": "No pending approvals",
                    "text": "ℹ️ No pending approvals right now.",
                    "inline_rows": poa_notify.INLINE_PRESETS["approval-expired"],
                }
            t = toks[0]
            lines = [
                "🔍 Pending Approval",
                f"• {t.get('summary') or t.get('op')}",
                f"• Expires in {t.get('expires_in_s', 0)}s",
            ]
            return {"ok": True, "mode": "reply", "toast": "Details shown", "text": "\n".join(lines), "inline_rows": None}
        it = items[0]
        lines = [
            "🔍 Pending Approval Details",
            f"• Action: {it.get('summary') or it.get('op')}",
        ]
        if it.get("wallet_alias"):
            lines.append(f"• Wallet: {it['wallet_alias']}")
        if it.get("amount_poa"):
            lines.append(f"• Amount: {it['amount_poa']} POA")
        lines.append(f"• Expires in {it.get('expires_in_s', 0)}s")
        return {"ok": True, "mode": "reply", "toast": "Details shown", "text": "\n".join(lines), "inline_rows": None}

    if action == "pda:status":
        snap = poa_jobs.collect_live_snapshot(state_dir=state_dir)
        card = poa_jobs.format_jobs_card(snap)
        rows = poa_jobs.recommend_inline_rows(snap)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": False,
            "toast": "Status updated",
            "text": f"{card}\nUpdated {_now_hms()}",
            "inline_rows": rows,
        }

    if action == "pda:job:pause":
        poa_jobs.set_job_control("pause", reason="telegram_inline", state_dir=state_dir)
        snap = poa_jobs.collect_live_snapshot(state_dir=state_dir)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": False,
            "toast": "Pause requested",
            "text": f"{poa_jobs.format_jobs_card(snap)}\n• Pauses cleanly after the current wave.",
            "inline_rows": poa_notify.INLINE_PRESETS["job-paused"],
        }

    if action == "pda:job:stop":
        poa_jobs.set_job_control("stop", reason="telegram_inline", state_dir=state_dir)
        snap = poa_jobs.collect_live_snapshot(state_dir=state_dir)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": False,
            "toast": "Stop requested",
            "text": f"{poa_jobs.format_jobs_card(snap)}\n• Stopping cleanly after current step.",
            "inline_rows": poa_notify.INLINE_PRESETS["job-interrupted"],
        }

    if action == "pda:job:resume":
        poa_jobs.set_job_control("run", state_dir=state_dir)
        res = poa_resume.resume_interrupted_jobs(dry_run=False, notify=True, state_dir=state_dir)
        cnt = int(res.get("resumed_count") or 0)
        msg = (
            f"▶️ Resumed {cnt} job(s) from checkpoint ({_now_hms()})."
            if cnt > 0
            else f"ℹ️ Pause cleared ({_now_hms()}) — no interrupted jobs waiting."
        )
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": False,
            "toast": "Resumed" if cnt > 0 else "Pause cleared",
            "text": msg,
            "inline_rows": poa_notify.INLINE_PRESETS["job-running"] if cnt > 0 else poa_notify.INLINE_PRESETS["post"],
        }

    if action == "pda:job:discard":
        info = poa_resume.list_resumable_jobs(state_dir=state_dir)
        discarded = 0
        for it in info.get("interrupted") or []:
            if poa_resume.cancel_resumable_job(str(it["job_id"]), state_dir=state_dir):
                discarded += 1
        poa_jobs.set_job_control("run", state_dir=state_dir)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": f"Discarded {discarded} job(s)",
            "text": f"🗑️ Discarded {discarded} interrupted job(s) ({_now_hms()}). Completed items stay safe.",
            "inline_rows": poa_notify.INLINE_PRESETS["post"],
        }

    if action == "pda:detect":
        from poa_tx_guard import load_watch_queue

        wq = load_watch_queue(state_dir).get("items") or {}
        ready = [
            v for v in wq.values()
            if isinstance(v, dict) and v.get("state") in ("PEER_FINAL", "CHECKPOINT_COVERED") and v.get("intent_id")
        ]
        if not ready:
            return {
                "ok": True,
                "mode": "reply",
                "toast": "No ready deposits",
                "text": f"⏳ {len(wq)} transfer(s) still confirming — none ready for Escrow Detect yet.",
                "inline_rows": [[{"text": "🔄 Refresh ETA", "callback_data": "pda:status"}]],
            }
        lines = [f"⚡ {len(ready)} deposit(s) confirmed and ready for Escrow Detect:"]
        for it in ready[:5]:
            lines.append(f"• {it.get('wallet_alias') or 'wallet'} · {it.get('amount_poa') or '?'} POA")
        return {
            "ok": True,
            "mode": "reply",
            "toast": f"{len(ready)} ready",
            "text": "\n".join(lines),
            "inline_rows": poa_notify.INLINE_PRESETS["escrow-detect-ready"],
        }

    if action in ("pda:balances", "pda:domains", "pda:auctions"):
        card_map = {
            "pda:balances": (poa_domains_cli.cmd_portfolio, argparse.Namespace(card=True)),
            "pda:domains": (poa_domains_cli.cmd_owner, argparse.Namespace(all=True, wallet=None, address=None, card=True)),
            "pda:auctions": (poa_domains_cli.cmd_market, argparse.Namespace(phase="live", limit=12, kind="all", max_price=None, card=True)),
        }
        fn, ns = card_map[action]
        _, txt = _run_captured(fn, ns)
        return {"ok": True, "mode": "reply", "toast": "Updated", "text": txt or "No data.", "inline_rows": None}

    if action == "pda:reconcile":
        _, txt = _run_captured(
            poa_domains_cli.cmd_reconcile_orders,
            argparse.Namespace(names=None, pending_file=None, limit_pages=15, save_ids=False, card=True, notify=False),
        )
        return {
            "ok": True,
            "mode": "reply",
            "toast": "Orders checked",
            "text": txt or "No pending orders found.",
            "inline_rows": poa_notify.INLINE_PRESETS["reconcile-orders"],
        }

    if action == "pda:site_check":
        _, txt = _run_captured(
            poa_domains_cli.cmd_site_check,
            argparse.Namespace(name="abcs", card=True, notify=False),
        )
        return {
            "ok": True,
            "mode": "reply",
            "toast": "Site check complete",
            "text": txt or "No site data.",
            "inline_rows": poa_notify.INLINE_PRESETS["reconcile-orders"],
        }

    if action.startswith("pda:confirm:"):
        hint = action.split(":", 2)[2].strip()
        rec = poa_confirm.load_latest_pending_action(kind=hint, state_dir=state_dir)
        if not rec:
            rec = poa_confirm.load_latest_pending_action(kind="any", state_dir=state_dir)
        if not rec:
            return {
                "ok": False,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Approval expired — 0 POA moved",
                "text": f"⌛ Approval expired ({_now_hms()}) — no POA was moved.\nTap Refresh Quote to prepare a fresh one.",
                "inline_rows": poa_notify.INLINE_PRESETS["approval-expired"],
            }
        script_name = str(rec.get("script") or "")
        if script_name not in poa_confirm.ALLOWED_STAGED_SCRIPTS:
            return {
                "ok": False,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Blocked invalid script",
                "text": "❌ Refused to run non-allowlisted script.",
                "inline_rows": None,
            }
        script_path = _BIN_DIR / script_name
        argv = [str(a) for a in (rec.get("argv") or [])]
        tok = str(rec.get("token") or "")
        aid = str(rec.get("action_id") or "")
        full_argv = [a for a in argv if a != "--dry-run"]
        if "--confirm" not in full_argv:
            full_argv.extend(["--confirm", tok])
        if "--notify" not in full_argv:
            full_argv.append("--notify")

        poa_confirm.pop_pending_action(aid, state_dir=state_dir)
        if rec.get("background") or script_name == "poa_batch.py":
            pid = _launch_staged_background(script_path, full_argv, aid, state_dir=state_dir)
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Launched in background!",
                "text": f"▶️ Launched ({_now_hms()}) — running in background (pid {pid}).\nTap Refresh ETA anytime to check time left.",
                "inline_rows": poa_notify.INLINE_PRESETS["job-running"],
            }
        try:
            proc = subprocess.run(
                [_python_bin(), str(script_path)] + full_argv,
                capture_output=True,
                text=True,
                cwd=str(_BIN_DIR),
                env=_clean_subprocess_env(state_dir),
                timeout=180,
            )
            if proc.returncode == 0:
                return {
                    "ok": True,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": "✅ Done!",
                    "text": f"✅ Completed ({_now_hms()}) — {rec.get('summary') or rec.get('op')}.",
                    "inline_rows": poa_notify.INLINE_PRESETS["post"],
                }
            err_tail = (proc.stderr or proc.stdout or "").strip()
            return {
                "ok": False,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Action stopped",
                "text": f"❌ Stopped ({_now_hms()}) — {_friendly_inline_error(err_tail)}",
                "error_detail": err_tail[-400:],
                "inline_rows": poa_notify.INLINE_PRESETS["retry"],
            }
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Still confirming — don't resend",
                "text": f"⏳ Still confirming on the network ({_now_hms()}) — don't resend, tracking automatically.",
                "inline_rows": poa_notify.INLINE_PRESETS["job-running"],
            }

    if action.startswith("pda:dir_static:"):
        code = action.split(":", 2)[2].strip()
        lbl = _STATIC_DIRECTIONS.get(code, code)
        _record_last_direction(lbl, code=code, state_dir=state_dir)
        if code == "wait_all":
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Waiting for settle",
                "text": f"⏳ Holding ({_now_hms()}) — waiting for remaining items to settle before launching.",
                "inline_rows": poa_notify.INLINE_PRESETS["job-paused"],
            }
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": f"Selected: {lbl}",
            "text": f"✅ Selected ({_now_hms()}): {lbl}\nReply if you'd like to adjust any amounts or wallets.",
            "inline_rows": [[{"text": "📋 Check Status", "callback_data": "pda:status"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}]],
        }

    if action.startswith("pda:dir:"):
        cid = action.split(":", 2)[2].strip()
        lbl = poa_notify.resolve_direction_choice(cid, state_dir=state_dir) or "choice"
        _record_last_direction(lbl, code=cid, state_dir=state_dir)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": f"Selected: {lbl[:32]}",
            "text": f"✅ Selected ({_now_hms()}): {lbl}",
            "inline_rows": None,
        }

    return {"ok": False, "mode": "restore", "toast": f"Unknown button: {action}"}


def _emit_json(payload: Dict[str, Any]) -> None:
    out = sys.__stdout__ if sys.__stdout__ is not None else sys.stdout
    out.write(json.dumps(payload) + "\n")
    out.flush()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Isolated worker for poa-domains-inline callbacks")
    ap.add_argument("--action", required=True, help="Callback action string (pda:...)")
    ap.add_argument("--state-dir", default=None, help="Optional override for POA_DOMAINS_HOME")
    args = ap.parse_args(argv)
    sd = Path(args.state_dir) if args.state_dir else None
    if sd is not None:
        os.environ["POA_DOMAINS_HOME"] = str(sd)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            res = execute_pda_action(args.action, state_dir=sd)
    except Exception as exc:
        res = {
            "ok": False,
            "mode": "reply",
            "toast": "Couldn't complete action",
            "text": f"⚠️ Stopped ({_now_hms()}) — {_friendly_inline_error(exc)}",
            "error_detail": f"{type(exc).__name__}: {exc}"[:400],
            "inline_rows": poa_notify.INLINE_PRESETS["retry"],
        }
    _emit_json(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
