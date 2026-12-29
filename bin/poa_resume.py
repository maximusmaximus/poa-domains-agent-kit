#!/usr/bin/env python3
"""
poa_resume.py — Durable, HMAC-Authenticated Resume Queue for Approved PoA Batch Jobs.

Guarantees that any user-approved multi-wallet job (`poa_batch.py buy-many`, `fund-escrow`,
`split`, `bid-many`) survives self-updates, gateway restarts, and full Raspberry Pi power reboots:
1. On user confirmation (`--confirm <pdt1_...>`), `poa_batch.py` registers an HMAC-signed
   resume ticket in `~/.poa-domains/resume_queue/<job_id>.json` (0600) AND copies any `/tmp/*.json`
   plan/targets/bids file into `~/.poa-domains/resume_queue/plans/<job_id>.json` so rebooting
   never loses `/tmp` inputs.
2. After a restart, self-update, or boot (and during periodic watchdog sweeps), `poa_resume.py resume`
   checks for interrupted `running` tickets whose PID is no longer alive, validates the HMAC
   signature (fail-closed — rejects tampered/unapproved files), and cleanly re-launches
   `poa_batch.py <cmd> ... --resume-job <job_id> --notify` detached outside the gateway cgroup.
3. Each batch skips already-completed/credited/sent items from its deterministic state file
   (zero double-spends) and emits a single plain-English Telegram update.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir, sign_resume_record, verify_resume_record
from poa_crypto import redact_secrets
from poa_notify import send_telegram

MAX_AUTO_RESUMES = 8
MIN_RESUME_BACKOFF_S = 20


def resume_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "resume_queue"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def resume_plans_dir(state_dir: Optional[Path] = None) -> Path:
    d = resume_dir(state_dir) / "plans"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def resume_logs_dir(state_dir: Optional[Path] = None) -> Path:
    d = resume_dir(state_dir) / "logs"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def resume_record_path(job_id: str, state_dir: Optional[Path] = None) -> Path:
    safe_id = "".join(c for c in str(job_id) if c.isalnum() or c in ("_", "-"))
    if not safe_id:
        raise ValueError("Invalid job_id")
    return resume_dir(state_dir) / f"{safe_id}.json"


def _atomic_write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".rq_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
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


def persist_durable_input_file(job_id: str, src_path: str, state_dir: Optional[Path] = None) -> str:
    """Copy a plan/targets/bids JSON file (often in /tmp) into durable ~/.poa-domains/resume_queue/plans/."""
    src = Path(src_path)
    dst = resume_plans_dir(state_dir) / f"{job_id}.json"
    if src.exists() and (not dst.exists() or src.resolve() != dst.resolve()):
        shutil.copy2(src, dst)
        try:
            os.chmod(dst, 0o600)
        except Exception:
            pass
    return str(dst)


def is_pid_alive(pid: Optional[int], expected_substr: str = "poa_batch.py") -> bool:
    """Check if PID is alive and (on Linux /proc) still corresponds to our batch process."""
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
    # Verify Linux /proc/<pid>/cmdline to guard against PID recycling after reboot
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.exists():
        try:
            raw = proc_cmd.read_bytes().decode("utf-8", errors="ignore")
            if expected_substr and expected_substr not in raw:
                return False
        except Exception:
            pass
    return True


def register_resumable_job(
    *,
    job_id: str,
    job_label: str,
    cmd: str,
    binding: Dict[str, Any],
    argv: List[str],
    state_file: str,
    total: int = 0,
    done: int = 0,
    pid: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Persist an HMAC-signed resume ticket immediately after user confirm token verification."""
    now_s = int(time.time())
    p = resume_record_path(job_id, state_dir)
    existing: Dict[str, Any] = {}
    if p.exists():
        try:
            existing = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    clean_argv = [str(a) for a in argv]
    mac = sign_resume_record(
        job_id=job_id,
        cmd=cmd,
        binding=binding,
        argv=clean_argv,
        state_file=str(state_file),
        state_dir=state_dir,
    )
    rec: Dict[str, Any] = {
        "job_id": job_id,
        "job_label": job_label,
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
        "last_resumed_at": existing.get("last_resumed_at"),
    }
    _atomic_write(p, rec)
    return rec


def load_resumable_job(job_id: str, state_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    p = resume_record_path(job_id, state_dir)
    if not p.exists():
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def update_resumable_progress(
    job_id: str,
    *,
    done: int,
    total: int,
    failed: int = 0,
    status: str = "running",
    pid: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    rec = load_resumable_job(job_id, state_dir)
    if not rec:
        return None
    rec["done"] = int(done)
    rec["total"] = int(total)
    rec["failed"] = int(failed)
    rec["status"] = status
    rec["updated_at"] = int(time.time())
    if pid is not None:
        rec["pid"] = int(pid)
    _atomic_write(resume_record_path(job_id, state_dir), rec)
    return rec


def complete_resumable_job(
    job_id: str,
    *,
    status: str = "done",
    done: Optional[int] = None,
    total: Optional[int] = None,
    failed: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> None:
    """Mark job finished and remove it from the active resume queue (archiving summary to history)."""
    p = resume_record_path(job_id, state_dir)
    rec = load_resumable_job(job_id, state_dir)
    if rec:
        rec["status"] = status
        if done is not None:
            rec["done"] = int(done)
        if total is not None:
            rec["total"] = int(total)
        if failed is not None:
            rec["failed"] = int(failed)
        rec["finished_at"] = int(time.time())
        hist_p = resume_dir(state_dir) / "history.json"
        hist: List[Dict[str, Any]] = []
        if hist_p.exists():
            try:
                loaded = json.loads(hist_p.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    hist = loaded
            except Exception:
                pass
        hist.insert(0, {
            "job_id": rec.get("job_id"),
            "job_label": rec.get("job_label"),
            "cmd": rec.get("cmd"),
            "status": rec.get("status"),
            "done": rec.get("done"),
            "total": rec.get("total"),
            "failed": rec.get("failed"),
            "resume_count": rec.get("resume_count", 0),
            "finished_at": rec["finished_at"],
        })
        _atomic_write(hist_p, hist[:30])
    try:
        p.unlink(missing_ok=True)
    except Exception:
        pass


def cancel_resumable_job(job_id: str, state_dir: Optional[Path] = None) -> bool:
    p = resume_record_path(job_id, state_dir)
    if not p.exists():
        return False
    complete_resumable_job(job_id, status="cancelled", state_dir=state_dir)
    return True


def list_resumable_jobs(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    rdir = resume_dir(state_dir)
    active: List[Dict[str, Any]] = []
    interrupted: List[Dict[str, Any]] = []
    invalid: List[Dict[str, Any]] = []
    for f in sorted(rdir.glob("*.json")):
        if f.name in ("history.json",) or f.name.startswith("."):
            continue
        try:
            rec = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            invalid.append({"file": f.name, "error": "unreadable_json"})
            continue
        if not isinstance(rec, dict) or not rec.get("job_id"):
            continue
        binding = rec.get("binding") if isinstance(rec.get("binding"), dict) else {}
        ok_sig, sig_code, sig_msg = verify_resume_record(rec, binding, state_dir=state_dir)
        pid = rec.get("pid")
        alive = is_pid_alive(pid)
        summary = {
            "job_id": rec.get("job_id"),
            "job_label": rec.get("job_label"),
            "cmd": rec.get("cmd"),
            "status": rec.get("status"),
            "pid": pid,
            "pid_alive": alive,
            "done": rec.get("done", 0),
            "total": rec.get("total", 0),
            "failed": rec.get("failed", 0),
            "resume_count": rec.get("resume_count", 0),
            "updated_at": rec.get("updated_at"),
            "mac_valid": ok_sig,
        }
        if not ok_sig:
            summary["error"] = f"{sig_code}: {sig_msg}"
            invalid.append(summary)
        elif alive:
            active.append(summary)
        elif rec.get("status") in ("running", "paused_hold", "interrupted"):
            interrupted.append(summary)
    return {
        "ok": True,
        "active_count": len(active),
        "interrupted_count": len(interrupted),
        "invalid_count": len(invalid),
        "active": active,
        "interrupted": interrupted,
        "invalid": invalid,
    }


def has_active_work(state_dir: Optional[Path] = None) -> bool:
    """Return True if any approved resumable batch job is currently alive."""
    info = list_resumable_jobs(state_dir=state_dir)
    return info["active_count"] > 0


def _python_bin() -> str:
    venv_py = Path.home() / ".hermes" / "hermes-agent" / "venv" / "bin" / "python"
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        return str(venv_py)
    return sys.executable


def _build_detached_cmd(py_cmd: List[str], job_id: str) -> List[str]:
    """Use `systemd-run --user --scope` on Linux when available so resumed jobs survive gateway restarts."""
    if sys.platform.startswith("linux") and shutil.which("systemd-run"):
        chk = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True)
        if chk.returncode in (0, 1) and chk.stdout.strip() in ("running", "degraded", "starting"):
            unit = f"poa-resume-{job_id}-{secrets.token_hex(3)}"
            return ["systemd-run", "--user", "--scope", "--quiet", f"--unit={unit}", "--"] + py_cmd
    return py_cmd


def resume_interrupted_jobs(
    *,
    notify: bool = True,
    dry_run: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify and re-launch any interrupted approved batch jobs cleanly from their checkpoint."""
    info = list_resumable_jobs(state_dir=state_dir)
    now_s = int(time.time())
    resumed: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    batch_script = str(Path(__file__).resolve().parent / "poa_batch.py")
    py = _python_bin()

    for item in info["interrupted"]:
        job_id = str(item["job_id"])
        rec = load_resumable_job(job_id, state_dir=state_dir)
        if not rec:
            continue
        binding = rec.get("binding") if isinstance(rec.get("binding"), dict) else {}
        ok_sig, code, msg = verify_resume_record(rec, binding, state_dir=state_dir)
        if not ok_sig:
            skipped.append({"job_id": job_id, "reason": f"{code}: {msg}"})
            continue
        rcount = int(rec.get("resume_count") or 0)
        if rcount >= MAX_AUTO_RESUMES:
            skipped.append({"job_id": job_id, "reason": f"max auto-resumes reached ({MAX_AUTO_RESUMES})"})
            continue
        last_r = int(rec.get("last_resumed_at") or 0)
        if last_r and (now_s - last_r) < MIN_RESUME_BACKOFF_S:
            skipped.append({"job_id": job_id, "reason": "resume backoff active"})
            continue

        # Ensure durable input file (if referenced in argv) still exists
        argv = list(rec.get("argv") or [])
        missing_file = None
        for idx, tok in enumerate(argv):
            if tok in ("--plan-file", "--targets-file", "--bids-file") and idx + 1 < len(argv):
                if not Path(argv[idx + 1]).is_file():
                    missing_file = argv[idx + 1]
                    break
        if missing_file:
            skipped.append({"job_id": job_id, "reason": f"missing plan file: {missing_file}"})
            continue

        py_cmd = [py, batch_script] + argv + ["--resume-job", job_id]
        if notify and "--notify" not in py_cmd:
            py_cmd.append("--notify")

        if dry_run:
            resumed.append({
                "job_id": job_id,
                "job_label": rec.get("job_label"),
                "done": rec.get("done", 0),
                "total": rec.get("total", 0),
                "would_run": py_cmd,
            })
            continue

        log_path = resume_logs_dir(state_dir) / f"{job_id}.log"
        launch_cmd = _build_detached_cmd(py_cmd, job_id)
        env = dict(os.environ)
        if state_dir:
            env["POA_DOMAINS_HOME"] = str(state_dir)

        with open(log_path, "ab") as lf:
            lf.write(f"\n--- Auto-resume #{rcount + 1} at {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n".encode("utf-8"))
            proc = subprocess.Popen(
                launch_cmd,
                stdout=lf,
                stderr=lf,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                env=env,
            )

        rec["pid"] = proc.pid
        rec["resume_count"] = rcount + 1
        rec["last_resumed_at"] = now_s
        rec["updated_at"] = now_s
        rec["status"] = "running"
        _atomic_write(resume_record_path(job_id, state_dir), rec)

        resumed.append({
            "job_id": job_id,
            "job_label": rec.get("job_label"),
            "pid": proc.pid,
            "done": rec.get("done", 0),
            "total": rec.get("total", 0),
            "resume_count": rec["resume_count"],
            "log_file": str(log_path),
        })
        if notify:
            label = str(rec.get("job_label") or rec.get("cmd") or "Job")
            done_n, total_n = int(rec.get("done") or 0), int(rec.get("total") or 0)
            prog = f" ({done_n}/{total_n} done)" if total_n > 0 else ""
            send_telegram(f"▶️ Resumed {label} after restart{prog}.")

    return {
        "ok": True,
        "dry_run": dry_run,
        "resumed_count": len(resumed),
        "skipped_count": len(skipped),
        "already_running": info["active_count"],
        "resumed": resumed,
        "skipped": skipped,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Durable Resume Queue for Approved PoA Domains Batch Jobs")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List active and interrupted resumable jobs")
    sub.add_parser("active", help="Exit 0 with active=true/false status for restart gates")

    p_res = sub.add_parser("resume", help="Re-launch interrupted approved jobs cleanly")
    p_res.add_argument("--dry-run", action="store_true")
    p_res.add_argument("--no-notify", action="store_true")

    p_can = sub.add_parser("cancel", help="Cancel a queued resumable job")
    p_can.add_argument("--job-id", required=True)

    args = parser.parse_args()
    try:
        if args.cmd == "list":
            print(json.dumps(list_resumable_jobs(), indent=2))
            return 0
        if args.cmd == "active":
            act = has_active_work()
            print(json.dumps({"ok": True, "active": act}, indent=2))
            return 0
        if args.cmd == "resume":
            res = resume_interrupted_jobs(notify=not args.no_notify, dry_run=args.dry_run)
            print(json.dumps(res, indent=2))
            return 0
        if args.cmd == "cancel":
            ok = cancel_resumable_job(args.job_id)
            print(json.dumps({"ok": ok, "job_id": args.job_id}, indent=2))
            return 0 if ok else 2
        return 1
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
