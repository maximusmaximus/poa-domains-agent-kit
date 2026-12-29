"""Unified live action, progress, rolling ETA, /proc scanning, and cooperative pause/stop control."""

from __future__ import annotations

import os
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import KitConfig
from .confirm import list_pending, list_pending_actions
from .formatters import estimate_eta_seconds, format_duration_short, format_eta, render_progress_bar
from .http import atomic_write_json, read_json
from .resume import is_pid_alive, list_resumable_jobs


def active_job_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "active_job.json"


def job_control_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "job_control.json"


def read_job_control(cfg: KitConfig, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    d = read_json(job_control_path(cfg, state_dir), None)
    if isinstance(d, dict):
        ts = float(d.get("requested_at") or 0)
        if ts and (time.time() - ts) > cfg.control_expiry_s:
            return {"action": "run"}
        return d
    return {"action": "run"}


def set_job_control(
    cfg: KitConfig,
    action: str,
    *,
    reason: str = "",
    job_id: str = "",
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    act = str(action or "run").strip().lower()
    if act not in ("run", "pause", "stop"):
        raise ValueError(f"Unsupported control action: {act!r}")
    p = job_control_path(cfg, state_dir)
    if act == "run":
        p.unlink(missing_ok=True)
        return {"ok": True, "action": "run"}
    rec = {"action": act, "reason": reason.strip(), "job_id": job_id.strip(), "requested_at": int(time.time())}
    atomic_write_json(p, rec)
    return {"ok": True, **rec}


def record_job(
    cfg: KitConfig,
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
    """Publish progress + rolling ETA from any script into active_job.json."""
    now = time.time()
    prev = read_json(active_job_path(cfg, state_dir), {}) or {}
    st_at = float(started_at if started_at is not None else (prev.get("started_at") if prev.get("job") == job else now))
    remaining = max(0, int(total) - int(done))
    eta_s = (
        estimate_eta_seconds(started_at=st_at, completed_this_run=max(0, int(done)), remaining_items=remaining, now=now)
        if status == "running" and remaining > 0
        else 0.0
    )
    rec: Dict[str, Any] = {
        "job": job,
        "batch_id": prev.get("batch_id") if prev.get("job") == job else f"job_{secrets.token_hex(4)}",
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
    atomic_write_json(active_job_path(cfg, state_dir), rec)
    return rec


def scan_live_processes(cfg: KitConfig, *, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """Scan Linux /proc for configured process_markers (skips self and shell wrappers)."""
    if not cfg.process_markers:
        return []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    cur_now = float(now if now is not None else time.time())
    my_pid = os.getpid()
    found: List[Dict[str, Any]] = []
    seen = set()

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            raw = (entry / "cmdline").read_bytes().decode("utf-8", errors="ignore")
            cmdline = " ".join(part for part in raw.split("\x00") if part).strip()
        except Exception:
            continue
        if not cmdline or cmdline.startswith(("/bin/sh -c ", "/bin/bash -c ", "/bin/bash -lic ")):
            continue
        for marker, label in cfg.process_markers:
            if marker in cmdline and marker not in seen:
                seen.add(marker)
                try:
                    el = max(0, int(cur_now - entry.stat().st_mtime))
                except Exception:
                    el = None
                found.append({
                    "pid": pid,
                    "marker": marker,
                    "label": label,
                    "elapsed_s": el,
                    "elapsed_human": format_duration_short(el) if el is not None else "",
                })
                break
    return found


def collect_live_snapshot(
    cfg: KitConfig,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
    scan_procs: bool = True,
) -> Dict[str, Any]:
    cur_now = float(now if now is not None else time.time())
    sd = state_dir or cfg.ensure_state_dir()

    aj = read_json(active_job_path(cfg, sd), None)
    if isinstance(aj, dict):
        upd = float(aj.get("updated_at") or 0)
        if upd and (cur_now - upd) > cfg.active_job_stale_s:
            aj = None
        elif (
            scan_procs
            and aj.get("status") in ("running", "paused_hold")
            and isinstance(aj.get("pid"), int)
            and not is_pid_alive(aj["pid"])
        ):
            aj = {**aj, "status": "exited", "eta_human": "", "eta_s": 0}
    else:
        aj = None

    resume_info = list_resumable_jobs(cfg, state_dir=sd)
    procs = scan_live_processes(cfg, now=cur_now) if scan_procs else []
    control = read_job_control(cfg, state_dir=sd)

    pending_toks = list_pending(cfg, state_dir=sd, now=int(cur_now)).get("pending") or []
    pending_staged = list_pending_actions(cfg, state_dir=sd, now=int(cur_now))

    rp_file = sd / "restart_pending.json"
    deferred_restart = read_json(rp_file, None) if rp_file.exists() else None

    aj_active = bool(aj and aj.get("status") in ("running", "paused_hold"))
    interrupted = resume_info["interrupted"]
    active_resumable = resume_info["active"]
    has_live_work = aj_active or bool(active_resumable) or bool(procs)

    if pending_staged or pending_toks:
        primary_state = "approval_needed"
    elif interrupted:
        primary_state = "interrupted"
    elif aj and aj.get("status") == "paused_hold":
        primary_state = "paused_hold"
    elif control.get("action") == "pause" and has_live_work:
        primary_state = "pausing"
    elif has_live_work:
        primary_state = "running"
    else:
        primary_state = "idle"

    return {
        "ok": True,
        "ts": int(cur_now),
        "primary_state": primary_state,
        "has_live_work": has_live_work,
        "active_job": aj if aj_active else None,
        "last_job": aj if (aj and not aj_active) else None,
        "active_resumable": active_resumable,
        "interrupted": interrupted,
        "live_processes": procs,
        "pending_approvals": pending_toks,
        "pending_actions": pending_staged,
        "deferred_restart": deferred_restart,
        "control": control,
    }


def format_jobs_card(snap: Dict[str, Any]) -> str:
    """Format a compact plain-English mobile status + progress + ETA card."""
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
            lines.append(f"⏳ {lbl} — paused ({dn}/{tot})")
            if bar:
                lines.append(bar)
            reason = str(aj.get("hold_reason") or "").strip()
            lines.append(f"• {reason or 'Waiting to resume automatically.'}")
        else:
            lines.append(f"⏳ {lbl}: {dn}/{tot}" + (f" · {eta_h}" if eta_h else ""))
            if bar:
                lines.append(f"{bar}" + (f" · elapsed {el_h}" if el_h else ""))
            step = str(aj.get("step") or "").strip()
            if step and step not in ("running", "complete"):
                lines.append(f"• Now: {step}")

    if not aj:
        for p in (snap.get("live_processes") or [])[:3]:
            el = f" ({p['elapsed_human']})" if p.get("elapsed_human") else ""
            lines.append(f"⏳ Running: {p['label']}{el}")

    for it in (snap.get("interrupted") or [])[:2]:
        lines.append(f"⏸ Interrupted: {it.get('job_label') or it.get('cmd')} ({it.get('done', 0)}/{it.get('total', 0)}) — ready to resume")

    pa = snap.get("pending_actions") or []
    pt = snap.get("pending_approvals") or []
    if pa:
        item = pa[0]
        lines.append(f"⚠️ Approval needed: {item.get('summary') or item.get('op')} ({format_duration_short(item.get('expires_in_s', 0))} left)")
    elif pt:
        item = pt[0]
        lines.append(f"⚠️ Approval needed: {item.get('summary') or item.get('op')} ({format_duration_short(item.get('expires_in_s', 0))} left)")

    ctrl = snap.get("control") or {}
    if ctrl.get("action") == "pause" and snap.get("has_live_work"):
        lines.append("• Pause requested — stops cleanly after current step.")
    elif ctrl.get("action") == "stop" and snap.get("has_live_work"):
        lines.append("• Stop requested — winding down cleanly.")

    if snap.get("deferred_restart"):
        lines.append("• Update restart queued until the current job finishes.")

    if not lines:
        last = snap.get("last_job")
        if isinstance(last, dict) and last.get("status") == "done":
            lines.append(f"🟢 Idle — last job finished: {last.get('job')} ({last.get('done', 0)}/{last.get('total', 0)})")
        else:
            lines.append("🟢 Idle — no jobs or approvals waiting.")
    return "\n".join(lines[:6])


def busy_count(cfg: KitConfig, *, state_dir: Optional[Path] = None) -> int:
    snap = collect_live_snapshot(cfg, state_dir=state_dir)
    return (1 if snap["active_job"] else 0) + len(snap["active_resumable"]) + len(snap["live_processes"])
