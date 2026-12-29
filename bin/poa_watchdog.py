#!/usr/bin/env python3
"""
poa_watchdog.py — Always-Online Watchdog & Silent Top Status Banner Updater.

Runs every 5 minutes via `poa-domains-watchdog.timer`:
1. Checks `hermes-gateway.service` liveness and auto-restarts silently if down.
2. Auto-resumes interrupted approved batch jobs (`poa_resume.py`) and runs deferred safe restarts.
3. Ensures managed timers (`poa-tx-watch`, `poa-domains-autoupdate`, `poa-domains-upstream-sync`) stay active.
4. Checks `poadomains.link` escrow readiness, PoA checkpoint lag, Venice AI credits, pending journal items, and disk usage.
5. Updates ONE silent, pinned top-of-chat Telegram status banner (`editMessageText`) — ZERO unsolicited
   chat messages and ZERO push notifications for platform/network/service health!
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import redact_secrets
from poa_http import format_escrow_state_human, http_request_json
from poa_notify import (
    _load_banner_state,
    _load_profile_env,
    update_status_banner,
)
from poa_resume import has_active_work, resume_interrupted_jobs
from poa_tx_guard import (
    NON_RETRYABLE_HOLD_CODES,
    extract_escrow_hold_code,
    inspect_checkpoint_health,
    inspect_escrow_pin_drift,
    load_watch_queue,
)

COOLDOWN_S = 1800
HOLD_STREAK_REQUIRED = 2
UNREACHABLE_STREAK_REQUIRED = 2
CHECKPOINT_STALL_ALERT_MIN = 90.0


def _state_file() -> Path:
    return get_state_dir() / "watchdog_state.json"


def _load_state() -> Dict[str, Any]:
    p = _state_file()
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {"alerts": {}, "last_escrow_state": None}


def _save_state(st: Dict[str, Any]) -> None:
    p = _state_file()
    p.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")


def check_hermes_gateway(st: Dict[str, Any]) -> Dict[str, Any]:
    try:
        res = subprocess.run(
            ["systemctl", "--user", "is-active", "hermes-gateway.service"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        active = res.stdout.strip() == "active"
    except Exception as e:
        return {"ok": False, "error": str(e)}

    if not active:
        subprocess.run(["systemctl", "--user", "restart", "hermes-gateway.service"], capture_output=True, timeout=20)
        time.sleep(4)
        res2 = subprocess.run(
            ["systemctl", "--user", "is-active", "hermes-gateway.service"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        restarted = res2.stdout.strip() == "active"
        return {"ok": restarted, "restarted": restarted}
    return {"ok": True, "active": True}


def check_escrow(st: Dict[str, Any]) -> Dict[str, Any]:
    origin = os.environ.get("POA_DOMAINS_ORIGIN", "https://poadomains.link").rstrip("/")
    code, ec, _ = http_request_json("GET", f"{origin}/v1/escrow/capabilities", timeout=10.0)
    if code == 200 and isinstance(ec, dict):
        st["escrow_fail_streak"] = 0
        state_key = (
            "disabled"
            if not ec.get("enabled")
            else ("paused" if ec.get("paused") else ("held" if ec.get("held") else "live"))
        )
        headline, _ = format_escrow_state_human(ec)
        st["last_escrow_state"] = state_key
        if state_key == "live":
            st["escrow_hold_streak"] = 0
        elif state_key in ("paused", "disabled"):
            st["escrow_hold_streak"] = HOLD_STREAK_REQUIRED
        else:
            st["escrow_hold_streak"] = int(st.get("escrow_hold_streak") or 0) + 1
        hold_code = extract_escrow_hold_code(ec) if state_key == "held" else None
        hold_reason = str(ec.get("holdReason") or "").strip() or None
        pin_drift: Optional[Dict[str, Any]] = None
        if state_key == "held" and hold_code in NON_RETRYABLE_HOLD_CODES:
            try:
                pin_drift = inspect_escrow_pin_drift(ec=ec, fetch_network=True, timeout=4.0)
            except Exception:
                pin_drift = None
        res_out: Dict[str, Any] = {
            "ok": True,
            "state": state_key,
            "summary": headline,
            "hold_streak": int(st.get("escrow_hold_streak") or 0),
        }
        if hold_code:
            res_out["hold_code"] = hold_code
        if hold_reason and state_key != "live":
            res_out["hold_reason"] = hold_reason
        if pin_drift is not None:
            res_out["pin_drift"] = pin_drift
        return res_out
    err_str = str(ec.get("error") if isinstance(ec, dict) else f"HTTP {code}")
    st["escrow_fail_streak"] = int(st.get("escrow_fail_streak") or 0) + 1
    return {
        "ok": False,
        "state": "unreachable",
        "fail_streak": int(st["escrow_fail_streak"]),
        "error": redact_secrets(err_str),
    }


def check_venice_balance(st: Dict[str, Any]) -> Dict[str, Any]:
    env = _load_profile_env()
    key = env.get("VENICE_API_KEY", "").strip()
    if not key:
        return {"ok": False, "skipped": True, "reason": "No VENICE_API_KEY"}
    code, resp, _ = http_request_json(
        "GET",
        "https://api.venice.ai/api/v1/api_keys/rate_limits",
        headers={"Authorization": f"Bearer {key}"},
        timeout=10.0,
    )
    if code == 200 and isinstance(resp, dict):
        data = resp.get("data", {}) if isinstance(resp.get("data"), dict) else {}
        bal = data.get("balances", {}) if isinstance(data.get("balances"), dict) else {}
        usd = float(bal.get("USD", 0) or 0)
        diem = float(bal.get("DIEM", 0) or 0)
        return {"ok": True, "usd": usd, "diem": diem, "total": usd + diem}
    return {"ok": False, "error": redact_secrets(str(resp))}


NON_SPEND_ACTIONS = frozenset({"intent", "detect", "view", "cancel", "expire", "list", "list-sub", "cancel-sub"})
UNKNOWN_ALERT_WINDOW_S = 6 * 3600


def _read_active_batch_job() -> Optional[Dict[str, Any]]:
    try:
        aj = get_state_dir() / "active_job.json"
        if aj.exists():
            d = json.loads(aj.read_text(encoding="utf-8"))
            if isinstance(d, dict) and d.get("status") in ("running", "paused_hold"):
                upd = int(d.get("updated_at") or 0)
                if upd and (time.time() - upd) < 1200:
                    return d
    except Exception:
        pass
    return None


def _has_active_batch_job() -> bool:
    """Return True if a batch/background order job is actively running."""
    if _read_active_batch_job() is not None:
        return True
    try:
        r = subprocess.run(["pgrep", "-f", "poa_batch.py|poa_domains_cli.py"], capture_output=True, text=True, timeout=3)
        if r.returncode == 0 and r.stdout.strip():
            return True
    except Exception:
        pass
    return False


def check_unknown_journal(st: Dict[str, Any]) -> Dict[str, Any]:
    jroot = get_state_dir() / "journal"
    watched_ids = set(load_watch_queue().get("items", {}).keys())
    now_s = int(time.time())
    recent_spend_unknowns = []
    watched_unknowns = []
    if jroot.exists():
        for f in jroot.rglob("*.json"):
            try:
                d = json.loads(f.read_text(encoding="utf-8"))
                st_val = d.get("state") or d.get("status")
                if st_val not in ("UNKNOWN", "BROADCAST_UNKNOWN"):
                    continue
                uid = d.get("entry_id") or d.get("txid") or f.stem
                if uid in watched_ids:
                    watched_unknowns.append(uid)
                    continue
                if d.get("action") in NON_SPEND_ACTIONS:
                    continue
                resp = d.get("response") if isinstance(d.get("response"), dict) else {}
                if resp.get("accepted") is False or str(resp.get("code") or "") in (
                    "NETWORK_HELD", "ESCROW_NETWORK_HELD", "ESCROW_STALE", "ESCROW_PAUSED", "ESCROW_DISABLED", "ESCROW_NODE_HTTP",
                    "ESCROW_PROTOCOL_CHANGED", "ESCROW_NODE_CHAIN",
                ):
                    continue
                created = int(d.get("created_at") or 0)
                if created and (now_s - created) > UNKNOWN_ALERT_WINDOW_S:
                    continue
                recent_spend_unknowns.append(uid)
            except Exception:
                pass
    count = len(recent_spend_unknowns)
    st["last_unknown_count"] = count
    return {
        "ok": True,
        "recent_unwatched_spend_unknowns": count,
        "watched_unknown_count": len(watched_unknowns),
    }


def check_checkpoint_lag(st: Dict[str, Any]) -> Dict[str, Any]:
    """Read checkpoint health cleanly (surfaced only on the silent top status banner, never chat)."""
    return inspect_checkpoint_health()


def check_tx_watcher(st: Dict[str, Any]) -> Dict[str, Any]:
    watched = len(load_watch_queue().get("items", {}))
    try:
        res = subprocess.run(
            ["systemctl", "--user", "is-active", "poa-tx-watch.timer"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        active = res.stdout.strip() == "active"
        if not active:
            subprocess.run(["systemctl", "--user", "start", "poa-tx-watch.timer"], capture_output=True, timeout=10)
            res2 = subprocess.run(
                ["systemctl", "--user", "is-active", "poa-tx-watch.timer"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            active = res2.stdout.strip() == "active"
        return {"ok": active, "timer_active": active, "watched_count": watched}
    except Exception as e:
        return {"ok": False, "watched_count": watched, "error": redact_secrets(str(e))}


def check_resume_queue(st: Dict[str, Any], *, escrow: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Auto-resume any user-approved batch jobs interrupted by crashes, restarts, or power loss."""
    hold_code = str((escrow or {}).get("hold_code") or "").strip().upper()
    if (escrow or {}).get("state") == "held" and hold_code in NON_RETRYABLE_HOLD_CODES:
        return {"ok": True, "skipped": True, "reason": f"Paused while store awaits update ({hold_code})"}
    try:
        return resume_interrupted_jobs(dry_run=False, notify=True)
    except Exception as e:
        return {"ok": False, "error": redact_secrets(str(e))}


def check_deferred_restart(st: Dict[str, Any]) -> Dict[str, Any]:
    """Complete a deferred safe restart once no batch, write CLI, or external jobs are active."""
    pending_file = get_state_dir() / "restart_pending.json"
    if not pending_file.exists():
        return {"ok": True, "pending": False}
    try:
        import poa_jobs

        busy = bool(poa_jobs.collect_live_snapshot(scan_procs=True).get("has_live_work"))
    except Exception:
        busy = has_active_work() or _has_active_batch_job()
    if busy:
        return {"ok": True, "pending": True, "waiting_for_active_job": True}
    try:
        meta = json.loads(pending_file.read_text(encoding="utf-8"))
    except Exception:
        meta = {}
    repo_root = Path(__file__).resolve().parent.parent
    rs = repo_root / "bin" / "poa_restart_safe.sh"
    if not rs.is_file():
        return {"ok": False, "pending": True, "error": "poa_restart_safe.sh missing"}
    cmd = ["bash", str(rs), "--no-notify", "--reason", str(meta.get("reason") or "deferred_watchdog")]
    if meta.get("render_config"):
        cmd.append("--render-config")
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return {"ok": res.returncode == 0, "pending": False, "executed": True, "rc": res.returncode}
    except Exception as e:
        return {"ok": False, "pending": True, "error": redact_secrets(str(e))}


def check_managed_timers(st: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure auto-update and upstream-sync systemd user timers remain active."""
    statuses: Dict[str, bool] = {}
    for unit in ("poa-domains-autoupdate.timer", "poa-domains-upstream-sync.timer"):
        try:
            r = subprocess.run(["systemctl", "--user", "is-active", unit], capture_output=True, text=True, timeout=5)
            active = r.stdout.strip() == "active"
            if not active:
                en = subprocess.run(["systemctl", "--user", "is-enabled", unit], capture_output=True, text=True, timeout=5)
                if en.stdout.strip() == "enabled":
                    subprocess.run(["systemctl", "--user", "start", unit], capture_output=True, timeout=10)
                    r2 = subprocess.run(["systemctl", "--user", "is-active", unit], capture_output=True, text=True, timeout=5)
                    active = r2.stdout.strip() == "active"
            statuses[unit] = active
        except Exception:
            statuses[unit] = False
    return {"ok": True, "timers": statuses}


def check_disk(st: Dict[str, Any]) -> Dict[str, Any]:
    total, used, _ = shutil.disk_usage(Path.home())
    pct = round((used / total) * 100, 1) if total else 0.0
    return {"ok": pct < 90.0, "disk_pct": pct}


def check_repo_sync_sha() -> str:
    repo_root = Path(__file__).resolve().parent.parent
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


def build_banner_sections(report: Dict[str, Any]) -> Dict[str, Optional[Dict[str, Any]]]:
    """Translate watchdog health into concise plain-English sections for the silent top pinned banner."""
    sections: Dict[str, Optional[Dict[str, Any]]] = {}

    # 1. Store / checkout section
    esc = report.get("escrow") or {}
    esc_state = esc.get("state")
    if esc_state == "live":
        sections["store"] = {
            "headline": "🟢 Store online · All systems normal",
            "detail": "Online",
            "severity": 0,
        }
    elif esc_state == "held":
        hold_code = str(esc.get("hold_code") or "").strip().upper()
        if hold_code == "ESCROW_PROTOCOL_CHANGED":
            sections["store"] = {
                "headline": "⛔ Store paused · registry update needed",
                "detail": "Waiting on poadomains.link pin update",
                "severity": 3,
            }
        elif hold_code == "ESCROW_NODE_CHAIN":
            sections["store"] = {
                "headline": "⛔ Store paused · network mismatch",
                "detail": "Public PoA chain identity did not match",
                "severity": 3,
            }
        elif int(esc.get("hold_streak") or 0) >= HOLD_STREAK_REQUIRED:
            sections["store"] = {
                "headline": "⏳ Store checkout paused · orders resume automatically",
                "detail": "Briefly paused while network catches up",
                "severity": 2,
            }
        else:
            sections["store"] = {
                "headline": "🟢 Store online · All systems normal",
                "detail": "Online (brief network sync)",
                "severity": 0,
            }
    elif esc_state in ("paused", "disabled"):
        sections["store"] = {
            "headline": "⏸️ Store checkout paused · orders waiting",
            "detail": "Paused until store reopens",
            "severity": 2,
        }
    elif esc_state == "unreachable":
        if int(esc.get("fail_streak") or 0) >= UNREACHABLE_STREAK_REQUIRED:
            sections["store"] = {
                "headline": "🟡 Store briefly unreachable · retrying",
                "detail": "Temporarily unreachable",
                "severity": 2,
            }

    # 2. Network confirmations section
    cp = report.get("checkpoint") or {}
    age_min = cp.get("checkpoint_age_min")
    verdict = cp.get("verdict")
    if verdict == "LAGGING_PAST_NOMINAL" and age_min is not None and float(age_min) >= CHECKPOINT_STALL_ALERT_MIN:
        mins = int(round(float(age_min)))
        sections["network"] = {
            "headline": f"⏳ Network confirmations behind (~{mins}m) · orders queued",
            "detail": f"Confirmations running ~{mins}m behind",
            "severity": 1,
        }
    else:
        sections["network"] = {
            "headline": "",
            "detail": "Normal",
            "severity": 0,
        }

    # 3. Active batch section (only shown while an approved order batch is running)
    aj = _read_active_batch_job()
    if aj:
        done_n = int(aj.get("done") or 0)
        tot_n = int(aj.get("total") or 0)
        eta_h = str(aj.get("eta_human") or "").strip()
        job_lbl = str(aj.get("job") or "Orders").strip()
        if aj.get("status") == "paused_hold":
            sections["batch"] = {
                "headline": f"⏳ {job_lbl}: waiting on store pause ({done_n}/{tot_n})",
                "detail": f"{job_lbl} paused ({done_n}/{tot_n}) · resumes automatically",
                "severity": 2,
            }
        else:
            suffix = f" · {eta_h}" if eta_h else ""
            sections["batch"] = {
                "headline": f"⏳ {job_lbl}: {done_n}/{tot_n}{suffix}",
                "detail": f"{job_lbl} {done_n}/{tot_n}{suffix}",
                "severity": 1,
            }
    else:
        sections["batch"] = None

    # 4. AI credits section (only warn on banner if low/depleted)
    ven = report.get("venice") or {}
    if ven.get("ok"):
        total_cr = float(ven.get("total", 0) or 0)
        usd_cr = float(ven.get("usd", 0) or 0)
        if total_cr <= 0.05:
            sections["credits"] = {
                "headline": "🔴 AI credits depleted — top up via @venice-key-managerPE_bot",
                "detail": f"${usd_cr:.2f} left (top up via @venice-key-managerPE_bot)",
                "severity": 3,
            }
        elif total_cr < 1.00:
            sections["credits"] = {
                "headline": f"🟡 AI credits low (${usd_cr:.2f}) — top up via @venice-key-managerPE_bot",
                "detail": f"${usd_cr:.2f} left",
                "severity": 2,
            }
        else:
            sections["credits"] = None

    # 5. System health (gateway failure or critical disk >= 90%)
    gw = report.get("gateway") or {}
    disk = report.get("disk") or {}
    disk_pct = float(disk.get("disk_pct", 0) or 0)
    if not gw.get("ok"):
        sections["system"] = {
            "headline": "🔴 Agent gateway offline — checking recovery",
            "detail": "Gateway restart needed",
            "severity": 3,
        }
    elif disk_pct >= 90.0:
        sections["system"] = {
            "headline": f"🟡 Pi storage nearly full ({disk_pct}%)",
            "detail": f"Disk {disk_pct}% full",
            "severity": 2,
        }
    elif gw.get("restarted"):
        sections["system"] = {
            "headline": "",
            "detail": "Auto-recovered cleanly",
            "severity": 0,
        }
    else:
        sections["system"] = None

    # 6. Repo tools SHA (self-heal stale "Agent tools up to date (<old_sha>)" without clobbering rollback warnings)
    repo_sha = str(report.get("repo_sha") or "").strip()
    if repo_sha:
        cur_sync = str(report.get("current_sync_detail") or "").strip()
        if not cur_sync or (cur_sync.startswith("Agent tools up to date (") and f"({repo_sha})" not in cur_sync):
            sections["sync"] = {
                "headline": "",
                "detail": f"Agent tools up to date ({repo_sha})",
                "severity": 0,
            }

    return sections


def main() -> int:
    st = _load_state()
    escrow_rep = check_escrow(st)
    cur_sync_detail = ""
    try:
        bs = _load_banner_state()
        cur_sync_detail = str(((bs.get("sections") or {}).get("sync") or {}).get("detail") or "")
    except Exception:
        cur_sync_detail = ""
    report = {
        "ts": int(time.time()),
        "gateway": check_hermes_gateway(st),
        "resume_queue": check_resume_queue(st, escrow=escrow_rep),
        "deferred_restart": check_deferred_restart(st),
        "tx_watcher": check_tx_watcher(st),
        "managed_timers": check_managed_timers(st),
        "escrow": escrow_rep,
        "checkpoint": check_checkpoint_lag(st),
        "venice": check_venice_balance(st),
        "journal": check_unknown_journal(st),
        "disk": check_disk(st),
        "repo_sha": check_repo_sync_sha(),
        "current_sync_detail": cur_sync_detail,
    }
    report["banner"] = update_status_banner(sections=build_banner_sections(report))
    _save_state(st)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
