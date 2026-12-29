"""Durable HMAC-authenticated resume queue for approved long-running batch jobs."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .config import KitConfig
from .confirm import sign_resume_record, verify_resume_record
from .http import atomic_write_json, read_json

MAX_AUTO_RESUMES = 8
MIN_RESUME_BACKOFF_S = 20


def resume_dir(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or cfg.ensure_state_dir()) / "resume_queue"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def resume_plans_dir(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    d = resume_dir(cfg, state_dir) / "plans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def resume_logs_dir(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    d = resume_dir(cfg, state_dir) / "logs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def resume_record_path(cfg: KitConfig, job_id: str, state_dir: Optional[Path] = None) -> Path:
    safe_id = "".join(c for c in str(job_id) if c.isalnum() or c in ("_", "-"))
    if not safe_id:
        raise ValueError("Invalid job_id")
    return resume_dir(cfg, state_dir) / f"{safe_id}.json"


def persist_durable_input_file(
    cfg: KitConfig,
    job_id: str,
    src_path: str,
    *,
    state_dir: Optional[Path] = None,
) -> str:
    """Copy a transient input file (e.g. from /tmp) into durable storage before running a batch."""
    src = Path(src_path)
    dst = resume_plans_dir(cfg, state_dir) / f"{job_id}.json"
    if src.is_file() and (not dst.exists() or src.resolve() != dst.resolve()):
        shutil.copy2(src, dst)
        try:
            os.chmod(dst, 0o600)
        except Exception:
            pass
    return str(dst)


def is_pid_alive(pid: Optional[int], expected_substr: str = "") -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.exists() and expected_substr:
        try:
            raw = proc_cmd.read_bytes().decode("utf-8", errors="ignore")
            if expected_substr not in raw:
                return False
        except Exception:
            pass
    return True


def register_resumable_job(
    cfg: KitConfig,
    *,
    job_id: str,
    job_label: str,
    script: str,
    cmd: str,
    binding: Dict[str, Any],
    argv: List[str],
    state_file: str,
    total: int = 0,
    done: int = 0,
    pid: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    now_s = int(time.time())
    p = resume_record_path(cfg, job_id, state_dir)
    existing = read_json(p, {})
    clean_argv = [str(a) for a in argv]
    mac = sign_resume_record(
        cfg,
        job_id=job_id,
        cmd=cmd,
        binding=binding,
        argv=clean_argv,
        state_file=str(state_file),
        state_dir=state_dir,
    )
    rec = {
        "job_id": job_id,
        "job_label": job_label,
        "script": script,
        "cmd": cmd,
        "binding": binding,
        "argv": clean_argv,
        "state_file": str(state_file),
        "resume_mac": mac,
        "status": "running",
        "pid": int(pid if pid is not None else os.getpid()),
        "done": int(done),
        "total": int(total),
        "failed": 0,
        "approved_at": int(existing.get("approved_at") or now_s),
        "started_at": int(existing.get("started_at") or now_s),
        "updated_at": now_s,
        "resume_count": int(existing.get("resume_count") or 0),
    }
    atomic_write_json(p, rec)
    return rec


def update_resumable_progress(
    cfg: KitConfig,
    job_id: str,
    *,
    done: int,
    total: int,
    failed: int = 0,
    status: str = "running",
    state_dir: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    p = resume_record_path(cfg, job_id, state_dir)
    rec = read_json(p, None)
    if not isinstance(rec, dict):
        return None
    rec.update({"done": int(done), "total": int(total), "failed": int(failed), "status": status, "updated_at": int(time.time())})
    atomic_write_json(p, rec)
    return rec


def complete_resumable_job(
    cfg: KitConfig,
    job_id: str,
    *,
    status: str = "done",
    done: Optional[int] = None,
    total: Optional[int] = None,
    failed: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> None:
    p = resume_record_path(cfg, job_id, state_dir)
    rec = read_json(p, None)
    if isinstance(rec, dict):
        hist_p = resume_dir(cfg, state_dir) / "history.json"
        hist = read_json(hist_p, [])
        if not isinstance(hist, list):
            hist = []
        hist.insert(0, {
            "job_id": job_id,
            "job_label": rec.get("job_label"),
            "status": status,
            "done": int(done if done is not None else rec.get("done", 0)),
            "total": int(total if total is not None else rec.get("total", 0)),
            "failed": int(failed if failed is not None else rec.get("failed", 0)),
            "finished_at": int(time.time()),
        })
        atomic_write_json(hist_p, hist[:50])
    p.unlink(missing_ok=True)


def cancel_resumable_job(cfg: KitConfig, job_id: str, *, state_dir: Optional[Path] = None) -> bool:
    p = resume_record_path(cfg, job_id, state_dir)
    if not p.is_file():
        return False
    p.unlink(missing_ok=True)
    return True


def list_resumable_jobs(
    cfg: KitConfig,
    *,
    state_dir: Optional[Path] = None,
    pid_checker: Callable[[Optional[int], str], bool] = is_pid_alive,
) -> Dict[str, List[Dict[str, Any]]]:
    active: List[Dict[str, Any]] = []
    interrupted: List[Dict[str, Any]] = []
    for p in sorted(resume_dir(cfg, state_dir).glob("*.json")):
        if p.name == "history.json":
            continue
        rec = read_json(p, None)
        if not isinstance(rec, dict):
            continue
        if rec.get("status") not in ("running", "paused_hold"):
            continue
        marker = str(rec.get("script") or "")
        if pid_checker(rec.get("pid"), marker):
            active.append(rec)
        else:
            interrupted.append(rec)
    return {"active": active, "interrupted": interrupted}


def launch_detached(cmd: List[str], *, log_file: Path, unit_name: str = "") -> int:
    """Launch a worker outside the caller's cgroup (via systemd-run --user --scope when available)."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    launch_cmd = cmd
    if sys.platform.startswith("linux") and shutil.which("systemd-run") and unit_name:
        chk = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True)
        if chk.returncode in (0, 1) and chk.stdout.strip() in ("running", "degraded", "starting"):
            launch_cmd = ["systemd-run", "--user", "--scope", "--quiet", f"--unit={unit_name}", "--"] + cmd
    with open(log_file, "ab") as lf:
        proc = subprocess.Popen(
            launch_cmd,
            stdout=lf,
            stderr=lf,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
    return int(proc.pid)


def resume_interrupted_jobs(
    cfg: KitConfig,
    *,
    script_dir: Path,
    python_bin: Optional[str] = None,
    dry_run: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Re-launch verified HMAC-signed interrupted jobs safely (fail-closed on tampering)."""
    py = python_bin or sys.executable
    info = list_resumable_jobs(cfg, state_dir=state_dir)
    resumed: List[str] = []
    skipped: List[Dict[str, str]] = []
    now_s = int(time.time())

    for rec in info["interrupted"]:
        jid = str(rec.get("job_id") or "")
        ok, code, msg = verify_resume_record(cfg, rec, state_dir=state_dir)
        if not ok:
            skipped.append({"job_id": jid, "reason": f"{code}: {msg}"})
            continue
        script_name = str(rec.get("script") or "")
        if not script_name or (cfg.allowed_staged_scripts and script_name not in cfg.allowed_staged_scripts):
            skipped.append({"job_id": jid, "reason": "SCRIPT_NOT_ALLOWED"})
            continue
        if int(rec.get("resume_count") or 0) >= MAX_AUTO_RESUMES:
            skipped.append({"job_id": jid, "reason": "MAX_AUTO_RESUMES"})
            continue
        last_r = int(rec.get("last_resumed_at") or 0)
        if last_r and (now_s - last_r) < MIN_RESUME_BACKOFF_S:
            skipped.append({"job_id": jid, "reason": "BACKOFF"})
            continue
        if dry_run:
            resumed.append(jid)
            continue
        full_cmd = [py, str(script_dir / script_name)] + [str(a) for a in (rec.get("argv") or [])] + ["--resume-job", jid]
        pid = launch_detached(
            full_cmd,
            log_file=resume_logs_dir(cfg, state_dir) / f"{jid}.log",
            unit_name=f"{cfg.callback_prefix}-resume-{jid}",
        )
        rec["pid"] = pid
        rec["resume_count"] = int(rec.get("resume_count") or 0) + 1
        rec["last_resumed_at"] = now_s
        rec["updated_at"] = now_s
        atomic_write_json(resume_record_path(cfg, jid, state_dir), rec)
        resumed.append(jid)

    return {
        "ok": True,
        "dry_run": dry_run,
        "resumed_count": len(resumed),
        "skipped_count": len(skipped),
        "already_running": len(info["active"]),
        "resumed": resumed,
        "skipped": skipped,
    }
