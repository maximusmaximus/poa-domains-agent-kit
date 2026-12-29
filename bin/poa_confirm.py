#!/usr/bin/env python3
"""
poa_confirm.py — Single-use, time-limited HMAC confirmation tokens (`pdt1_<32hex>`).

Every POA-spending or key-mutating action MUST first run in dry-run mode to mint a token
cryptographically bound to the exact operation, wallet, target, amount (integer micros),
and canonical parameters hash. Execution fails closed unless the exact valid token is
supplied with `--confirm <token>` within its TTL (default 180s, max 300s).

Tokens are stored 0600 on disk so the LLM can never invent or replay one.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_crypto import canonical_json

TOKEN_PREFIX = "pdt1_"
TOKEN_RE = re.compile(r"^pdt1_[0-9a-f]{32}$")
DEFAULT_TTL_S = 180
MIN_TTL_S = 60
MAX_TTL_S = 900


def get_state_dir() -> Path:
    base = os.environ.get("POA_DOMAINS_HOME")
    p = Path(base) if base else (Path.home() / ".poa-domains")
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except Exception:
        pass
    return p


def _secret_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "confirm_secret"


def _store_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "confirm_tokens.json"


def _ensure_secret(state_dir: Optional[Path] = None) -> bytes:
    sp = _secret_path(state_dir)
    if sp.exists():
        raw = sp.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    secret = secrets.token_hex(32).encode("ascii")
    sp.write_bytes(secret + b"\n")
    try:
        os.chmod(sp, 0o600)
    except Exception:
        pass
    return secret


def _load_store(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    path = _store_path(state_dir)
    if not path.exists():
        return {"tokens": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("tokens"), dict):
            return data
    except Exception:
        pass
    return {"tokens": {}}


def _save_store(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    path = _store_path(state_dir)
    tmp = path.parent / f".confirm_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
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


def canonical_binding(
    *,
    op: str,
    wallet_alias: str,
    actor: str,
    target: str,
    amount_micros: int = 0,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministic binding object that ties a confirm token to exact spend/key fields."""
    params_hash = hashlib.sha256(canonical_json(params or {}).encode("utf-8")).hexdigest()
    return {
        "op": str(op).strip().lower(),
        "wallet_alias": str(wallet_alias).strip(),
        "actor": str(actor).strip(),
        "target": str(target).strip(),
        "amount_micros": int(amount_micros),
        "params_sha256": params_hash,
    }


def _compute_mac(secret: bytes, token: str, binding: Dict[str, Any], expires_at: int) -> str:
    msg = f"{token}|{expires_at}|{canonical_json(binding)}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def mint_token(
    binding: Dict[str, Any],
    *,
    ttl_s: int = DEFAULT_TTL_S,
    summary: str = "",
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
    allow_short_ttl: bool = False,
) -> Dict[str, Any]:
    now_ts = int(now if now is not None else time.time())
    low = 1 if allow_short_ttl else MIN_TTL_S
    ttl = max(low, min(MAX_TTL_S, int(ttl_s)))
    expires_at = now_ts + ttl
    token = TOKEN_PREFIX + secrets.token_hex(16)
    secret = _ensure_secret(state_dir)
    mac = _compute_mac(secret, token, binding, expires_at)

    store = _load_store(state_dir)
    tokens = store["tokens"]
    # Prune expired entries
    for k in list(tokens.keys()):
        if tokens[k].get("expires_at", 0) < now_ts:
            del tokens[k]

    tokens[token] = {
        "binding": binding,
        "expires_at": expires_at,
        "created_at": now_ts,
        "mac": mac,
        "summary": summary,
        "consumed": False,
    }
    _save_store(store, state_dir)
    return {
        "confirm_token": token,
        "expires_at": expires_at,
        "ttl_s": ttl,
        "binding": binding,
        "summary": summary,
    }


def verify_and_consume(
    token: Optional[str],
    expected_binding: Dict[str, Any],
    *,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
    consume: bool = True,
) -> Tuple[bool, str, str]:
    """
    Verify token against expected binding and consume it (one-shot).
    Returns `(ok, code, message)`.
    """
    if not token:
        return False, "CONFIRM_MISSING", "Missing --confirm token. Run --dry-run first and get user button approval."
    if not isinstance(token, str) or not TOKEN_RE.match(token.strip()):
        return False, "CONFIRM_MALFORMED", "Confirm token must match pdt1_<32 hex> from a --dry-run preview."
    tok = token.strip()
    now_ts = int(now if now is not None else time.time())
    store = _load_store(state_dir)
    rec = store["tokens"].get(tok)
    if not rec:
        return False, "CONFIRM_UNKNOWN", "Confirm token not found or already consumed/discarded."
    if rec.get("consumed"):
        return False, "CONFIRM_CONSUMED", "Confirm token was already used."
    expires_at = int(rec.get("expires_at", 0))
    if now_ts > expires_at:
        del store["tokens"][tok]
        _save_store(store, state_dir)
        pop_pending_action(tok[-12:], state_dir=state_dir)
        return False, "CONFIRM_EXPIRED", "Confirm token expired. Re-run --dry-run for a fresh quote and button approval."

    secret = _ensure_secret(state_dir)
    stored_binding = rec.get("binding", {})
    expected_mac = _compute_mac(secret, tok, stored_binding, expires_at)
    if not hmac.compare_digest(str(rec.get("mac", "")), expected_mac):
        return False, "CONFIRM_TAMPERED", "Confirm token HMAC verification failed."

    if canonical_json(stored_binding) != canonical_json(expected_binding):
        return (
            False,
            "CONFIRM_MISMATCH",
            "Confirm token does not match this exact operation, wallet, target, amount, or parameters.",
        )

    if consume:
        del store["tokens"][tok]
        _save_store(store, state_dir)
        pop_pending_action(tok[-12:], state_dir=state_dir)
    return True, "OK", "Confirmed"


def should_auto_notify_dry_run(state_dir: Optional[Path] = None) -> bool:
    """
    Return True when button-only confirm is enabled and dry-run should auto-send
    inline Telegram buttons even if the caller omitted `--notify`.
    Skipped in tests/CI when `POA_NO_AUTO_NOTIFY=1` or Telegram env is unset.
    """
    if os.environ.get("POA_NO_AUTO_NOTIFY", "").strip().lower() in ("1", "true", "yes"):
        return False
    if not require_button_confirm_enabled(state_dir):
        return False
    try:
        from poa_notify import _load_profile_env

        env = _load_profile_env()
        return bool(env.get("TELEGRAM_BOT_TOKEN") and (env.get("TELEGRAM_HOME_CHANNEL") or env.get("TELEGRAM_ALLOWED_USERS") or env.get("POA_DOMAINS_TG_CHAT_ID")))
    except Exception:
        return False


def require_button_confirm_enabled(state_dir: Optional[Path] = None) -> bool:
    """
    Return True when dry-run stdout must omit raw `confirm_token` (`pdt1_...`) so
    agents and scratch scripts can NEVER self-approve — approval must come from a
    Telegram inline button tap (`pda:confirm:*`) reading the 0600 staged file.
    Controlled by `POA_REQUIRE_BUTTON_CONFIRM=1|0` or `<state_dir>/require_button_confirm`.
    """
    env_v = os.environ.get("POA_REQUIRE_BUTTON_CONFIRM")
    if env_v is not None:
        return env_v.strip().lower() in ("1", "true", "yes", "on")
    return ((state_dir or get_state_dir()) / "require_button_confirm").is_file()


def public_confirm_fields(
    token_info: Dict[str, Any],
    *,
    staged: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Fields safe to print in `--dry-run` stdout JSON.
    When button-only confirmation is enabled and the action is staged on disk for
    `pda:confirm:*`, raw `confirm_token` is omitted so only a real TG tap executes it.
    """
    if staged and require_button_confirm_enabled(state_dir):
        return {
            "confirm_token_redacted": "staged_for_telegram_button",
            "approval_required": (
                "Telegram inline button tap required (auto-confirm disabled). "
                "Re-run with --notify if buttons were not sent, then STOP and wait for user tap."
            ),
        }
    return {"confirm_token": token_info["confirm_token"]}


def list_pending(state_dir: Optional[Path] = None, now: Optional[int] = None) -> Dict[str, Any]:
    now_ts = int(now if now is not None else time.time())
    store = _load_store(state_dir)
    active = []
    for tok, rec in list(store["tokens"].items()):
        if rec.get("expires_at", 0) >= now_ts and not rec.get("consumed"):
            active.append(
                {
                    "token_prefix": tok[:11] + "...",
                    "op": rec.get("binding", {}).get("op"),
                    "wallet_alias": rec.get("binding", {}).get("wallet_alias"),
                    "target": rec.get("binding", {}).get("target"),
                    "amount_micros": rec.get("binding", {}).get("amount_micros"),
                    "expires_in_s": rec["expires_at"] - now_ts,
                    "summary": rec.get("summary", ""),
                }
            )
    return {"pending_count": len(active), "pending": active}


def cancel_all(state_dir: Optional[Path] = None) -> int:
    store = _load_store(state_dir)
    count = len(store["tokens"])
    store["tokens"] = {}
    _save_store(store, state_dir)
    clear_pending_actions(state_dir=state_dir)
    return count


ALLOWED_STAGED_SCRIPTS = frozenset({
    "poa_domains_cli.py",
    "poa_batch.py",
    "poa_market_ops.py",
    "poa_keys.py",
    "poa_tracker.py",
    "poa_plan_builder.py",
})


def pending_actions_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "pending_actions"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def stage_pending_action(
    *,
    token: str,
    script: str,
    argv: list,
    summary: str,
    kind: str = "spend",
    op: str = "",
    wallet_alias: str = "",
    target: str = "",
    amount_poa: str = "",
    expires_at: int = 0,
    background: bool = False,
    state_dir: Optional[Path] = None,
) -> Optional[Path]:
    """
    Store a structured, allowlisted action spec (`0600`) bound to a single-use confirm token
    so Telegram inline button taps (`pda:confirm:*`) can execute directly in Python without
    copying raw `pdt1_...` tokens through LLM context.
    """
    s_name = Path(str(script)).name
    if s_name not in ALLOWED_STAGED_SCRIPTS:
        return None
    if not token or not TOKEN_RE.match(str(token).strip()):
        return None
    tok = str(token).strip()
    now_ts = int(time.time())
    exp_ts = int(expires_at) if expires_at else (now_ts + DEFAULT_TTL_S)
    rec = {
        "action_id": tok[-12:],
        "token": tok,
        "script": s_name,
        "argv": [str(a) for a in argv],
        "summary": str(summary)[:220],
        "kind": str(kind or "spend"),
        "op": str(op or ""),
        "wallet_alias": str(wallet_alias or ""),
        "target": str(target or ""),
        "amount_poa": str(amount_poa or ""),
        "background": bool(background),
        "created_at": now_ts,
        "expires_at": exp_ts,
    }
    p = pending_actions_dir(state_dir) / f"{tok[-12:]}.json"
    tmp = p.parent / f".pa_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass
    return p


def list_pending_actions(state_dir: Optional[Path] = None, *, now: Optional[int] = None) -> list:
    now_ts = int(now if now is not None else time.time())
    d = pending_actions_dir(state_dir)
    out = []
    for p in sorted(d.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(rec, dict):
                continue
            exp = int(rec.get("expires_at") or 0)
            if exp and now_ts > exp:
                p.unlink(missing_ok=True)
                continue
            out.append({
                "action_id": rec.get("action_id"),
                "script": rec.get("script"),
                "kind": rec.get("kind"),
                "op": rec.get("op"),
                "wallet_alias": rec.get("wallet_alias"),
                "target": rec.get("target"),
                "amount_poa": rec.get("amount_poa"),
                "summary": rec.get("summary"),
                "background": bool(rec.get("background")),
                "created_at": int(rec.get("created_at") or 0),
                "expires_in_s": max(0, exp - now_ts) if exp else 0,
            })
        except Exception:
            continue
    return out


def load_latest_pending_action(
    *,
    kind: Optional[str] = None,
    action_id: Optional[str] = None,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Load the newest matching unexpired staged action (includes token internally for execution only)."""
    now_ts = int(now if now is not None else time.time())
    d = pending_actions_dir(state_dir)
    candidates = sorted(d.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
    for p in candidates:
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(rec, dict):
                continue
            exp = int(rec.get("expires_at") or 0)
            if exp and now_ts > exp:
                p.unlink(missing_ok=True)
                continue
            if action_id and str(rec.get("action_id")) != str(action_id):
                continue
            if kind and kind != "any" and str(rec.get("kind") or "") != kind:
                continue
            rec["_path"] = str(p)
            return rec
        except Exception:
            continue
    return None


def pop_pending_action(action_id: str, state_dir: Optional[Path] = None) -> bool:
    p = pending_actions_dir(state_dir) / f"{action_id}.json"
    if p.exists():
        try:
            p.unlink(missing_ok=True)
            return True
        except Exception:
            return False
    return False


def clear_pending_actions(state_dir: Optional[Path] = None) -> int:
    d = pending_actions_dir(state_dir)
    n = 0
    for p in d.glob("*.json"):
        try:
            p.unlink(missing_ok=True)
            n += 1
        except Exception:
            pass
    return n


def sign_resume_record(
    *,
    job_id: str,
    cmd: str,
    binding: Dict[str, Any],
    argv: list,
    state_file: str,
    state_dir: Optional[Path] = None,
) -> str:
    """
    Create an HMAC-SHA256 signature authorizing automatic restart/reboot resume of an ALREADY
    user-confirmed batch job. Bound to exact job_id, cmd, binding, argv, and state_file.
    """
    secret = _ensure_secret(state_dir)
    payload = canonical_json({
        "job_id": str(job_id),
        "cmd": str(cmd),
        "binding": binding,
        "argv": [str(a) for a in argv],
        "state_file": str(state_file),
    })
    msg = f"resume_v1|{payload}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_resume_record(
    record: Dict[str, Any],
    expected_binding: Dict[str, Any],
    *,
    state_dir: Optional[Path] = None,
) -> Tuple[bool, str, str]:
    """Fail-closed HMAC + binding check before auto-resuming an interrupted approved job."""
    if not isinstance(record, dict):
        return False, "RESUME_INVALID", "Resume record is malformed."
    stored_mac = str(record.get("resume_mac") or "")
    if len(stored_mac) != 64:
        return False, "RESUME_MAC_MISSING", "Resume record is missing a valid HMAC signature."
    stored_binding = record.get("binding")
    if not isinstance(stored_binding, dict):
        return False, "RESUME_BINDING_MISSING", "Resume record is missing binding metadata."
    expected_mac = sign_resume_record(
        job_id=str(record.get("job_id") or ""),
        cmd=str(record.get("cmd") or ""),
        binding=stored_binding,
        argv=list(record.get("argv") or []),
        state_file=str(record.get("state_file") or ""),
        state_dir=state_dir,
    )
    if not hmac.compare_digest(stored_mac, expected_mac):
        return False, "RESUME_MAC_INVALID", "Resume record HMAC verification failed (tampered)."
    if canonical_json(stored_binding) != canonical_json(expected_binding):
        return False, "RESUME_BINDING_MISMATCH", "Resume record does not match this exact approved job."
    if record.get("status") not in ("running", "paused_hold", "interrupted"):
        return False, "RESUME_NOT_ACTIVE", f"Resume record is already finished ({record.get('status')})."
    return True, "OK", "Resume authorized"


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect or cancel pending PoA confirmation tokens")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List active unconsumed confirm tokens & staged actions (masked)")
    sub.add_parser("cancel-all", help="Discard all pending confirm tokens & staged actions")
    sub.add_parser("list-staged", help="List staged inline approval actions (masked, no raw tokens)")
    args = parser.parse_args()
    if args.cmd == "list":
        out = list_pending()
        out["staged_actions"] = list_pending_actions()
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "list-staged":
        print(json.dumps({"ok": True, "staged_actions": list_pending_actions()}, indent=2))
        return 0
    if args.cmd == "cancel-all":
        n = cancel_all()
        print(json.dumps({"ok": True, "cancelled": n}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
