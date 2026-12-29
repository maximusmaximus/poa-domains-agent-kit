"""Zero-LLM resumable playbook runner with cooperative pause/stop & live ETA publishing."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .config import KitConfig
from .http import atomic_write_json, read_json
from .jobs import read_job_control, record_job, set_job_control


@dataclass
class PlaybookResult:
    ok: bool
    status: str  # "done" | "partial" | "stopped"
    done: int
    skipped: int
    failed: int
    total: int
    elapsed_s: int
    failures: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "done": self.done,
            "skipped": self.skipped,
            "failed": self.failed,
            "total": self.total,
            "elapsed_s": self.elapsed_s,
            "failures": self.failures,
        }


def run_playbook(
    cfg: KitConfig,
    *,
    job_name: str,
    items: List[Dict[str, Any]],
    key_fn: Callable[[Dict[str, Any]], str],
    step_fn: Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]],
    state_path: Path,
    progress_every: int = 10,
    pause_poll_s: float = 5.0,
    on_update: Optional[Callable[[Dict[str, Any]], None]] = None,
    state_dir: Optional[Path] = None,
    control_reader: Optional[Callable[[], str]] = None,
    control_clearer: Optional[Callable[[], None]] = None,
) -> PlaybookResult:
    """
    Execute a deterministic list of items with ZERO LLM tokens:
    - Resumes cleanly by skipping keys with `status` in ("done", "skipped") in `state_path`.
    - `step_fn(item, state)` should return `{"status": "done"|"skipped"|"failed", ...}`.
    - Honors cooperative `pause` (holds in-place until `run` or `stop`) and `stop` (exits cleanly).
    - Publishes rolling ETA & PID into `active_job.json`.
    """
    state: Dict[str, Any] = read_json(state_path, {})
    if not isinstance(state, dict):
        state = {}

    total = len(items)
    started_at = time.time()
    my_pid = os.getpid()

    def _read_ctrl() -> str:
        if control_reader is not None:
            return str(control_reader() or "run")
        return str(read_job_control(cfg, state_dir=state_dir).get("action") or "run")

    def _clear_ctrl() -> None:
        if control_clearer is not None:
            control_clearer()
        else:
            set_job_control(cfg, "run", state_dir=state_dir)

    def _counts() -> tuple[int, int, int, List[Dict[str, Any]]]:
        d = s = f = 0
        fails: List[Dict[str, Any]] = []
        for it in items:
            rec = state.get(key_fn(it))
            if not isinstance(rec, dict):
                continue
            st = rec.get("status")
            if st == "done":
                d += 1
            elif st == "skipped":
                s += 1
            elif st == "failed":
                f += 1
                fails.append({"key": key_fn(it), "reason": rec.get("reason") or rec.get("code") or "failed"})
        return d, s, f, fails

    def _emit(step: str, status: str = "running") -> None:
        d, s, f, _ = _counts()
        rec = record_job(
            cfg,
            job=job_name,
            done=d + s,
            total=total,
            step=step,
            status=status,
            failed=f,
            started_at=started_at,
            pid=my_pid,
            state_dir=state_dir,
        )
        if on_update is not None:
            on_update(rec)

    _emit("starting", "running")
    step_every = max(1, int(progress_every))

    for idx, item in enumerate(items, start=1):
        ctrl = _read_ctrl()
        if ctrl == "stop":
            _clear_ctrl()
            d, s, f, fails = _counts()
            _emit("stopped by user", "partial")
            return PlaybookResult(False, "stopped", d, s, f, total, int(time.time() - started_at), fails)
        if ctrl == "pause":
            _emit("paused by user", "paused_hold")
            while True:
                time.sleep(pause_poll_s)
                cur = _read_ctrl()
                if cur == "stop":
                    _clear_ctrl()
                    d, s, f, fails = _counts()
                    _emit("stopped by user", "partial")
                    return PlaybookResult(False, "stopped", d, s, f, total, int(time.time() - started_at), fails)
                if cur == "run":
                    _emit(f"resumed at {idx}/{total}", "running")
                    break

        k = key_fn(item)
        prev = state.get(k)
        if isinstance(prev, dict) and prev.get("status") in ("done", "skipped"):
            continue

        try:
            res = step_fn(item, state)
        except Exception as exc:
            res = {"status": "failed", "reason": str(exc)[:200]}

        if not isinstance(res, dict) or res.get("status") not in ("done", "skipped", "failed"):
            res = {"status": "failed", "reason": "invalid step result"}
        state[k] = {**res, "updated_at": int(time.time())}
        atomic_write_json(state_path, state)

        if idx % step_every == 0 or idx == total:
            _emit(f"item {idx}/{total}", "running")

    d, s, f, fails = _counts()
    final_status = "done" if f == 0 else "partial"
    _emit("complete", final_status)
    return PlaybookResult(f == 0, final_status, d, s, f, total, int(time.time() - started_at), fails)
