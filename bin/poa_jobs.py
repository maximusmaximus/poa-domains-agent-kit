#!/usr/bin/env python3
"""
poa_jobs.py — Unified Live Action, Progress, ETA & Cooperative Control Tool.

Answers "what's happening right now and how much time is left?" in plain English across:
- `poa_batch.py` jobs (`active_job.json`) and external scripts via `poa_jobs.py record`
- Durable resume queue (`poa_resume.py`: active & interrupted approved jobs)
- Live running `/proc` worker processes (`poa_batch.py`, `poa_domains_cli.py` writes, `auction-*`, `buy100.py`)
- External progress files (e.g. `buy100.progress.json` when present)
- Confirming network transfers (`watch_queue.json`) with rough remaining ETA
- Pending user approvals (`confirm_tokens.json` + `pending_actions/`) with countdown timers
- Deferred safe restarts (`restart_pending.json`)
- Cooperative pause/stop flags (`job_control.json`) honored safely at wave boundaries
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
VENDOR_ROOT = Path(__file__).resolve().parent.parent / "vendor"
if VENDOR_ROOT.is_dir():
    sys.path.insert(0, str(VENDOR_ROOT))
from poa_confirm import get_state_dir, list_pending, list_pending_actions
from poa_crypto import redact_secrets
from poa_http import format_duration_short
from poa_notify import (
    INLINE_PRESETS,
    send_or_edit_progress_card,
    update_status_banner,
)
from poa_resume import cancel_resumable_job, is_pid_alive, list_resumable_jobs, resume_interrupted_jobs
from poa_tx_guard import load_watch_queue
from hermes_tg_kit.formatters import format_eta as _htk_format_eta


def format_eta(seconds: Optional[float]) -> str:
    """Use shared hermes-tg-kit ETA formatter with 72h sanity cap."""
    return _htk_format_eta(seconds, max_reasonable_s=72 * 3600)

WRITE_CLI_SUBCMDS = frozenset({
    "buy-new",
    "buy-sub",
    "escrow-cmd",
    "reprice",
    "title",
    "redeem-coupon",
    "sign-command",
    "agree-terms",
})

EXTERNAL_SCRIPT_MARKERS = (
    ("poa_market_ops.py", "Market & auction batch"),
    ("auction-reladder.py", "Auction reladder"),
    ("auction-ladder.py", "Auction ladder"),
    ("auction-open.sh", "Opening auctions"),
    ("buy100.py", "Bulk domain buying"),
    ("poa_bidwatch.py", "Auction bid watch"),
)


def _atomic_write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".jobs_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def active_job_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "active_job.json"


def job_control_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "job_control.json"


def external_jobs_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "external_jobs"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def render_progress_bar(done: int, total: int, width: int = 10) -> str:
    """Render a compact mobile-safe progress bar (`█████░░░░░ 50%`)."""
    tot = max(0, int(total))
    dn = max(0, int(done))
    if tot <= 0:
        return ""
    frac = min(1.0, dn / float(tot))
    filled = int(round(frac * width))
    pct = int(round(frac * 100))
    return f"{'█' * filled}{'░' * (width - filled)} {pct}%"


def estimate_eta_seconds(
    *,
    started_at: float,
    completed_this_run: int,
    remaining_items: int,
    fallback_sec_per_item: float = 15.0,
    now: Optional[float] = None,
) -> float:
    if remaining_items <= 0:
        return 0.0
    elapsed = max(0.0, (now if now is not None else time.time()) - float(started_at))
    if completed_this_run > 0 and elapsed >= 1.0:
        return (elapsed / float(completed_this_run)) * float(remaining_items)
    return float(remaining_items) * float(fallback_sec_per_item)


def read_job_control(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = job_control_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                # Auto-expire stale pause/stop requests after 6 hours
                ts = float(d.get("requested_at") or 0)
                if ts and (time.time() - ts) > 6 * 3600:
                    return {"action": "run"}
                return d
        except Exception:
            pass
    return {"action": "run"}


def set_job_control(action: str, *, reason: str = "", job_id: str = "", state_dir: Optional[Path] = None) -> Dict[str, Any]:
    act = str(action or "run").strip().lower()
    if act not in ("run", "pause", "stop"):
        raise ValueError(f"Unsupported control action: {act!r}")
    if act == "run":
        p = job_control_path(state_dir)
        try:
            p.unlink(missing_ok=True)
        except Exception:
            pass
        return {"ok": True, "action": "run"}
    rec = {
        "action": act,
        "reason": reason.strip(),
        "job_id": job_id.strip(),
        "requested_at": int(time.time()),
    }
    _atomic_write(job_control_path(state_dir), rec)
    return {"ok": True, **rec}


def _read_active_job_raw(state_dir: Optional[Path] = None, *, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    p = active_job_path(state_dir)
    if not p.exists():
        return None
    try:
        job = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(job, dict):
            return None
        cur_now = float(now if now is not None else time.time())
        updated = float(job.get("updated_at") or 0)
        if updated and (cur_now - updated) > 7200:
            return None
        return job
    except Exception:
        return None


def _read_proc_cmdline(pid: int) -> Optional[str]:
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if not proc_cmd.exists():
        return None
    try:
        raw = proc_cmd.read_bytes().decode("utf-8", errors="ignore")
        return " ".join(part for part in raw.split("\x00") if part).strip()
    except Exception:
        return None


def _read_proc_elapsed_s(pid: int, now: float) -> Optional[int]:
    stat_p = Path(f"/proc/{pid}")
    try:
        return max(0, int(now - stat_p.stat().st_mtime))
    except Exception:
        return None


def scan_live_processes(*, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """Scan Linux `/proc` for live PoA order/batch/external scripts (never raises, skips self)."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    cur_now = float(now if now is not None else time.time())
    my_pid = os.getpid()
    found: List[Dict[str, Any]] = []
    seen_labels = set()

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        cmdline = _read_proc_cmdline(pid)
        if not cmdline:
            continue
        # Ignore shell wrapper lines (`/bin/sh -c ...`) so child python is reported once
        if cmdline.startswith(("/bin/sh -c ", "/bin/bash -c ", "/bin/bash -lic ")):
            continue
        if "poa_jobs.py" in cmdline:
            continue

        elapsed_s = _read_proc_elapsed_s(pid, cur_now)
        label = ""
        kind = "worker"
        target = ""

        if "poa_batch.py" in cmdline:
            label = "Domain batch"
            kind = "batch"
            for sub in ("buy-many", "fund-escrow", "split", "bid-many"):
                if f" {sub}" in cmdline:
                    target = sub
                    break
        elif "poa_domains_cli.py" in cmdline:
            for sub in WRITE_CLI_SUBCMDS:
                if f" {sub}" in cmdline:
                    label = f"Domain order ({sub})"
                    kind = "single_write"
                    target = sub
                    break
        else:
            for marker, friendly in EXTERNAL_SCRIPT_MARKERS:
                if marker in cmdline:
                    label = friendly
                    kind = "external"
                    target = marker
                    break

        if not label:
            continue
        dedupe_key = (kind, target)
        if dedupe_key in seen_labels and kind in ("external", "batch"):
            continue
        seen_labels.add(dedupe_key)
        found.append({
            "pid": pid,
            "kind": kind,
            "label": label,
            "target": target,
            "elapsed_s": elapsed_s,
            "elapsed_human": format_duration_short(elapsed_s) if elapsed_s is not None else "",
        })
    return found


def parse_buy100_progress_file(path: Path, *, now: Optional[float] = None, target_per_wallet: int = 100) -> Optional[Dict[str, Any]]:
    """Parse external `buy100.progress.json` read-only into normalized progress + ETA."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("done"), dict):
            return None
        cur_now = float(now if now is not None else time.time())
        done_map = data["done"]
        wallet_counts: Dict[str, int] = {}
        total_bought = 0
        for w, names in done_map.items():
            cnt = len(names) if isinstance(names, list) else 0
            wallet_counts[str(w)] = cnt
            total_bought += cnt
        complete_wallets = [w for w, c in wallet_counts.items() if c >= target_per_wallet]
        active_wallet = ""
        active_done = 0
        for w, c in sorted(wallet_counts.items()):
            if 0 < c < target_per_wallet:
                active_wallet = w
                active_done = c
        # Estimate target wallet count from sibling buy_wallets.txt if present
        wallets_txt = path.parent / "buy_wallets.txt"
        planned_wallets = len(wallet_counts)
        if wallets_txt.is_file():
            try:
                wl = [ln.strip() for ln in wallets_txt.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if wl:
                    planned_wallets = max(planned_wallets, len(wl))
            except Exception:
                pass
        planned_total = planned_wallets * target_per_wallet
        remaining = max(0, planned_total - total_bought)
        st_mtime = path.stat().st_mtime
        age_s = max(0, int(cur_now - st_mtime))
        # Use sibling buy100.py mtime as approximate run start when recent
        py_p = path.parent / "buy100.py"
        started_guess = py_p.stat().st_mtime if py_p.is_file() else (cur_now - 600)
        elapsed_s = max(1.0, cur_now - started_guess)
        # Only compute rate if file updated in the last 30 min
        eta_human = ""
        eta_s: Optional[int] = None
        if age_s < 1800 and remaining > 0 and total_bought > 0:
            # Estimate conservative per-domain rate when start time is approximate
            sec_per_item = max(8.0, min(90.0, elapsed_s / max(1, total_bought)))
            eta_s = int(round(sec_per_item * remaining))
            eta_human = format_eta(eta_s)
        return {
            "source": "buy100.progress.json",
            "label": "Bulk domain buying",
            "done": total_bought,
            "total": planned_total,
            "active_wallet": active_wallet,
            "active_wallet_done": active_done,
            "active_wallet_target": target_per_wallet,
            "completed_wallets": len(complete_wallets),
            "planned_wallets": planned_wallets,
            "updated_age_s": age_s,
            "eta_s": eta_s,
            "eta_human": eta_human,
            "status": "running" if age_s < 900 else "stale",
        }
    except Exception:
        return None


def _external_progress_candidates(state_dir: Optional[Path] = None) -> List[Path]:
    paths: List[Path] = []
    if state_dir is None:
        paths.append(Path.home() / ".hermes" / "profiles" / "poaswap" / "cache" / "scratch" / "buy100.progress.json")
        paths.append(Path.home() / ".hermes" / "profiles" / "poa-domains" / "cache" / "scratch" / "buy100.progress.json")
    ej_dir = (state_dir or get_state_dir()) / "external_jobs"
    if ej_dir.is_dir():
        paths.extend(sorted(ej_dir.glob("*.json")))
    return paths


def record_external_job(
    *,
    job: str,
    done: int,
    total: int,
    step: str = "",
    status: str = "running",
    failed: int = 0,
    started_at: Optional[float] = None,
    hold_reason: str = "",
    pid: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Publish progress + rolling ETA from ANY script into `active_job.json`."""
    now = time.time()
    prev = _read_active_job_raw(state_dir, now=now) or {}
    st_at = float(started_at if started_at is not None else (prev.get("started_at") if prev.get("job") == job else now))
    remaining = max(0, int(total) - int(done))
    eta_s = estimate_eta_seconds(
        started_at=st_at,
        completed_this_run=max(0, int(done)),
        remaining_items=remaining,
        now=now,
    ) if status == "running" and remaining > 0 else 0.0
    rec: Dict[str, Any] = {
        "job": job,
        "batch_id": prev.get("batch_id") if prev.get("job") == job else f"ext_{secrets.token_hex(4)}",
        "status": status,
        "done": int(done),
        "total": int(total),
        "failed": int(failed),
        "step": step,
        "started_at": int(st_at),
        "updated_at": int(now),
        "elapsed_s": int(max(0, now - st_at)),
        "elapsed_human": format_duration_short(now - st_at),
        "eta_s": int(round(eta_s)) if status == "running" else 0,
        "eta_human": format_eta(eta_s) if (status == "running" and remaining > 0) else "",
    }
    if pid is not None and int(pid) > 1:
        rec["pid"] = int(pid)
    elif prev.get("job") == job and isinstance(prev.get("pid"), int):
        rec["pid"] = int(prev["pid"])
    if hold_reason:
        rec["hold_reason"] = hold_reason
    _atomic_write(active_job_path(state_dir), rec)
    return rec


def collect_live_snapshot(
    *,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
    scan_procs: bool = True,
    extra_progress_files: Optional[List[Path]] = None,
) -> Dict[str, Any]:
    """Collect a single unified snapshot of everything running, waiting, pending, or paused."""
    cur_now = float(now if now is not None else time.time())
    sd = state_dir or get_state_dir()

    aj = _read_active_job_raw(sd, now=cur_now)
    resume_info = list_resumable_jobs(state_dir=sd)
    procs = scan_live_processes(now=cur_now) if scan_procs else []
    control = read_job_control(sd)

    # Demote ghost active_job entries whose recorded PID died or whose known external worker exited
    if isinstance(aj, dict) and aj.get("status") in ("running", "paused_hold") and scan_procs:
        if isinstance(aj.get("pid"), int) and not is_pid_alive(aj["pid"]):
            aj = {**aj, "status": "exited", "eta_human": "", "eta_s": 0}
        else:
            live_labels = {str(p.get("label") or "") for p in procs}
            known_ext_labels = {lbl for _, lbl in EXTERNAL_SCRIPT_MARKERS}
            if str(aj.get("job") or "") in known_ext_labels and str(aj.get("job") or "") not in live_labels:
                aj = {**aj, "status": "exited", "eta_human": "", "eta_s": 0}
    if isinstance(aj, dict) and aj.get("eta_s"):
        if float(aj.get("eta_s") or 0) > 72 * 3600:
            aj = {**aj, "eta_human": ""}

    # Check external progress files (only surface buy100 when its process is live during /proc scans)
    external_jobs: List[Dict[str, Any]] = []
    buy100_live = any("buy100" in p.get("target", "") for p in procs)
    cand_files = extra_progress_files if extra_progress_files is not None else _external_progress_candidates(state_dir)
    for pf in cand_files:
        if pf.name == "buy100.progress.json":
            parsed = parse_buy100_progress_file(pf, now=cur_now)
            if parsed and (buy100_live if scan_procs else parsed["status"] == "running"):
                external_jobs.append(parsed)
        elif pf.is_file():
            try:
                raw = json.loads(pf.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("status") in ("running", "paused_hold"):
                    upd = float(raw.get("updated_at") or 0)
                    if not upd or (cur_now - upd) < 1800:
                        external_jobs.append(raw)
            except Exception:
                pass

    # Confirming transfers (separate still-unsettled from PEER_FINAL awaiting snapshot)
    wq = load_watch_queue(sd).get("items") or {}
    pending_vals = [v for v in wq.values() if isinstance(v, dict) and v.get("state") != "PEER_FINAL"]
    settled_vals = [v for v in wq.values() if isinstance(v, dict) and v.get("state") == "PEER_FINAL"]
    confirming_txs = len(pending_vals)
    settled_awaiting_snapshot = len(settled_vals)
    confirm_eta = ""
    if confirming_txs > 0:
        oldest = min(int(v.get("created_at") or cur_now) for v in pending_vals)
        age_m = max(0, int((cur_now - oldest) / 60))
        confirm_eta = "~1–3m left" if age_m < 3 else f"waiting {age_m}m"

    # Pending user approvals (token countdown + staged action summary)
    pending_toks = list_pending(state_dir=sd, now=int(cur_now)).get("pending") or []
    pending_staged = list_pending_actions(state_dir=sd, now=int(cur_now))

    # Deferred restart marker
    rp_file = sd / "restart_pending.json"
    deferred_restart = None
    if rp_file.exists():
        try:
            deferred_restart = json.loads(rp_file.read_text(encoding="utf-8"))
        except Exception:
            deferred_restart = {"pending": True}

    # Determine primary state for smart button selection
    aj_active = bool(aj and aj.get("status") in ("running", "paused_hold"))
    interrupted_jobs = resume_info.get("interrupted") or []
    active_resume_jobs = resume_info.get("active") or []
    has_live_work = aj_active or bool(active_resume_jobs) or bool(procs) or bool(external_jobs)

    if pending_staged or pending_toks:
        primary_state = "approval_needed"
    elif interrupted_jobs:
        primary_state = "interrupted"
    elif aj and aj.get("status") == "paused_hold":
        primary_state = "paused_hold"
    elif control.get("action") == "pause" and has_live_work:
        primary_state = "pausing"
    elif has_live_work:
        primary_state = "running"
    elif confirming_txs > 0 or settled_awaiting_snapshot > 0:
        primary_state = "confirming"
    else:
        primary_state = "idle"

    return {
        "ok": True,
        "ts": int(cur_now),
        "primary_state": primary_state,
        "has_live_work": has_live_work,
        "active_job": aj if aj_active else None,
        "last_job": aj if (aj and not aj_active) else None,
        "active_resumable": active_resume_jobs,
        "interrupted": interrupted_jobs,
        "live_processes": procs,
        "external_jobs": external_jobs,
        "confirming_tx_count": confirming_txs,
        "awaiting_snapshot_count": settled_awaiting_snapshot,
        "confirming_eta": confirm_eta,
        "pending_approvals": pending_toks,
        "pending_actions": pending_staged,
        "deferred_restart": deferred_restart,
        "control": control,
    }


def format_jobs_card(snap: Dict[str, Any]) -> str:
    """Format a crisp, plain-English mobile status + ETA card (zero technical jargon)."""
    lines: List[str] = []

    aj = snap.get("active_job")
    if isinstance(aj, dict):
        dn = int(aj.get("done") or 0)
        tot = int(aj.get("total") or 0)
        lbl = str(aj.get("job") or "Active job")
        st = str(aj.get("status") or "running")
        bar = render_progress_bar(dn, tot)
        eta_h = str(aj.get("eta_human") or "").strip()
        el_h = str(aj.get("elapsed_human") or "").strip()
        if st == "paused_hold":
            lines.append(f"⏳ {lbl} — paused waiting on store ({dn}/{tot})")
            if bar:
                lines.append(bar)
            lines.append("• Resumes automatically once the store clears.")
        else:
            head = f"⏳ {lbl}: {dn}/{tot}"
            if eta_h:
                head += f" · {eta_h}"
            lines.append(head)
            if bar:
                extra = f" · elapsed {el_h}" if el_h else ""
                lines.append(f"{bar}{extra}")
            step = str(aj.get("step") or "").strip()
            if step and step not in ("running", "complete"):
                lines.append(f"• Now: {step}")

    for ext in (snap.get("external_jobs") or []):
        dn = int(ext.get("done") or 0)
        tot = int(ext.get("total") or 0)
        lbl = str(ext.get("label") or ext.get("job") or "Background task")
        bar = render_progress_bar(dn, tot)
        eta_h = str(ext.get("eta_human") or "").strip()
        head = f"⏳ {lbl}: {dn}/{tot}" + (f" · {eta_h}" if eta_h else "")
        lines.append(head)
        if bar:
            w_info = ""
            if ext.get("active_wallet"):
                w_info = f" · {ext['active_wallet']} ({ext.get('active_wallet_done', 0)}/{ext.get('active_wallet_target', 100)})"
            lines.append(f"{bar}{w_info}")

    if not aj and not snap.get("external_jobs"):
        procs = snap.get("live_processes") or []
        for p in procs[:3]:
            el = f" ({p['elapsed_human']})" if p.get("elapsed_human") else ""
            lines.append(f"⏳ Running: {p['label']}{el}")

    interrupted = snap.get("interrupted") or []
    for it in interrupted[:2]:
        lines.append(
            f"⏸ Interrupted: {it.get('job_label') or it.get('cmd')} "
            f"({it.get('done', 0)}/{it.get('total', 0)}) — ready to resume"
        )

    pending_actions = snap.get("pending_actions") or []
    pending_toks = snap.get("pending_approvals") or []
    if pending_actions:
        pa = pending_actions[0]
        exp_s = max(0, int(pa.get("expires_in_s") or 0))
        lines.append(f"⚠️ Approval needed: {pa.get('summary') or pa.get('op')} ({format_duration_short(exp_s)} left)")
    elif pending_toks:
        pt = pending_toks[0]
        exp_s = max(0, int(pt.get("expires_in_s") or 0))
        lines.append(f"⚠️ Approval needed: {pt.get('summary') or pt.get('op')} ({format_duration_short(exp_s)} left)")

    conf_n = int(snap.get("confirming_tx_count") or 0)
    if conf_n > 0:
        eta_c = str(snap.get("confirming_eta") or "").strip()
        noun = "transfer" if conf_n == 1 else "transfers"
        lines.append(f"🔒 {conf_n} {noun} still confirming" + (f" · {eta_c}" if eta_c else ""))
    snap_n = int(snap.get("awaiting_snapshot_count") or 0)
    if snap_n > 0:
        noun = "transfer" if snap_n == 1 else "transfers"
        lines.append(f"⏳ {snap_n} {noun} settled, awaiting snapshot")

    ctrl = snap.get("control") or {}
    if ctrl.get("action") == "pause" and snap.get("has_live_work"):
        lines.append("• Pause requested — stops cleanly after current step.")
    elif ctrl.get("action") == "stop" and snap.get("has_live_work"):
        lines.append("• Stop requested — winding down cleanly.")

    if snap.get("deferred_restart"):
        lines.append("• Update restart queued until the current job finishes.")

    if not lines:
        last_job = snap.get("last_job")
        if isinstance(last_job, dict) and last_job.get("status") == "done":
            lines.append(f"🟢 Idle — last job finished: {last_job.get('job')} ({last_job.get('done', 0)}/{last_job.get('total', 0)})")
        else:
            lines.append("🟢 Idle — no jobs or approvals waiting.")
    return "\n".join(lines[:6])


def recommend_inline_rows(snap: Dict[str, Any]) -> Optional[List[List[Dict[str, str]]]]:
    """Return contextual inline Telegram buttons matching the exact current task state."""
    st = str(snap.get("primary_state") or "idle")
    if st == "approval_needed":
        actions = snap.get("pending_actions") or []
        if actions:
            kind = str(actions[0].get("kind") or "spend")
            preset_key = {
                "large": "confirm-large-spend",
                "batch": "confirm-batch",
                "key": "confirm-key",
                "tracker": "confirm-tracker",
                "plan": "confirm-plan",
            }.get(kind, "confirm-spend")
            return INLINE_PRESETS[preset_key]
        return INLINE_PRESETS["confirm-spend"]
    if st == "interrupted":
        return INLINE_PRESETS["job-interrupted"]
    if st == "paused_hold":
        return INLINE_PRESETS["job-paused"]
    if st in ("running", "pausing"):
        return INLINE_PRESETS["job-running"]
    if st == "confirming":
        return [
            [{"text": "🔄 Refresh ETA", "callback_data": "pda:status"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}],
        ]
    return [
        [{"text": "🔄 Refresh Status", "callback_data": "pda:status"}, {"text": "🪙 Balances", "callback_data": "pda:balances"}],
    ]


def cmd_status(args: argparse.Namespace) -> int:
    snap = collect_live_snapshot()
    card = format_jobs_card(snap)
    if args.send_card or args.edit_card:
        rows = recommend_inline_rows(snap)
        res = send_or_edit_progress_card(
            card,
            inline_rows=rows,
            force_new=bool(args.send_card and not args.edit_card),
        )
        print(json.dumps({"ok": True, "card": card, "telegram": res}, indent=2))
        return 0
    if args.card:
        print(card)
        return 0
    out = dict(snap)
    out["telegram_card"] = card
    out["inline_rows"] = recommend_inline_rows(snap)
    print(json.dumps(out, indent=2))
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    rec = record_external_job(
        job=args.job,
        done=args.done,
        total=args.total,
        step=args.step,
        status=args.status,
        failed=args.failed,
        started_at=args.started_at,
        hold_reason=args.hold_reason,
        pid=args.pid,
    )
    if args.update_card:
        snap = collect_live_snapshot()
        send_or_edit_progress_card(format_jobs_card(snap), inline_rows=recommend_inline_rows(snap))
    if args.update_banner:
        if args.status in ("running", "paused_hold"):
            eta_h = rec.get("eta_human") or ""
            suf = f" · {eta_h}" if eta_h else ""
            update_status_banner(
                section="batch",
                headline=f"⏳ {args.job}: {args.done}/{args.total}{suf}",
                detail=f"{args.job} {args.done}/{args.total}{suf}",
                severity=2 if args.status == "paused_hold" else 1,
            )
        else:
            update_status_banner(clear_section="batch")
    print(json.dumps({"ok": True, **rec}, indent=2))
    return 0


def cmd_pause(args: argparse.Namespace) -> int:
    print(json.dumps(set_job_control("pause", reason=args.reason, job_id=args.job_id), indent=2))
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    res = set_job_control("stop", reason=args.reason, job_id=args.job_id)
    if args.job_id:
        res["cancelled_resume"] = cancel_resumable_job(args.job_id)
    print(json.dumps(res, indent=2))
    return 0


def cmd_clear_control(args: argparse.Namespace) -> int:
    print(json.dumps(set_job_control("run"), indent=2))
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    set_job_control("run")
    res = resume_interrupted_jobs(dry_run=args.dry_run, notify=not args.no_notify)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


def cmd_discard(args: argparse.Namespace) -> int:
    ok = cancel_resumable_job(args.job_id)
    print(json.dumps({"ok": ok, "job_id": args.job_id}, indent=2))
    return 0 if ok else 2


def cmd_is_busy(args: argparse.Namespace) -> int:
    snap = collect_live_snapshot()
    cnt = (
        (1 if snap.get("active_job") else 0)
        + len(snap.get("active_resumable") or [])
        + len(snap.get("live_processes") or [])
        + len(snap.get("external_jobs") or [])
    )
    print(cnt)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Unified Live Job, Progress, ETA & Control Tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show all live jobs, pending approvals, confirming txs & ETA")
    p_st.add_argument("--card", action="store_true", help="Print only the compact Telegram card")
    p_st.add_argument("--send-card", action="store_true", help="Post a live inline ETA progress card to Telegram")
    p_st.add_argument("--edit-card", action="store_true", help="Edit the existing live inline ETA card in-place")

    sub.add_parser("list", help="Alias for status JSON")
    sub.add_parser("is-busy", help="Print count of active live jobs/workers (for safe restart deferral)")

    p_rec = sub.add_parser("record", help="Publish progress + rolling ETA from any script into active_job.json")
    p_rec.add_argument("--job", required=True)
    p_rec.add_argument("--done", type=int, required=True)
    p_rec.add_argument("--total", type=int, required=True)
    p_rec.add_argument("--step", default="")
    p_rec.add_argument("--status", default="running", choices=["running", "paused_hold", "done", "failed", "partial"])
    p_rec.add_argument("--failed", type=int, default=0)
    p_rec.add_argument("--started-at", type=float, default=None)
    p_rec.add_argument("--hold-reason", default="")
    p_rec.add_argument("--pid", type=int, default=None)
    p_rec.add_argument("--update-card", action="store_true")
    p_rec.add_argument("--update-banner", action="store_true")

    p_pa = sub.add_parser("pause", help="Signal running batch jobs to pause cleanly after current wave")
    p_pa.add_argument("--reason", default="user_paused")
    p_pa.add_argument("--job-id", default="")

    p_sp = sub.add_parser("stop", help="Signal running batch jobs to stop cleanly after current wave")
    p_sp.add_argument("--reason", default="user_stopped")
    p_sp.add_argument("--job-id", default="")

    sub.add_parser("clear-control", help="Clear any cooperative pause/stop signal")

    p_res = sub.add_parser("resume", help="Clear pause flag and auto-resume interrupted approved jobs")
    p_res.add_argument("--dry-run", action="store_true")
    p_res.add_argument("--no-notify", action="store_true")

    p_dis = sub.add_parser("discard", help="Discard an interrupted job from the resume queue")
    p_dis.add_argument("--job-id", required=True)

    args = parser.parse_args()
    try:
        if args.cmd in ("status", "list"):
            return cmd_status(args)
        if args.cmd == "is-busy":
            return cmd_is_busy(args)
        if args.cmd == "record":
            return cmd_record(args)
        if args.cmd == "pause":
            return cmd_pause(args)
        if args.cmd == "stop":
            return cmd_stop(args)
        if args.cmd == "clear-control":
            return cmd_clear_control(args)
        if args.cmd == "resume":
            return cmd_resume(args)
        if args.cmd == "discard":
            return cmd_discard(args)
        return 1
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
