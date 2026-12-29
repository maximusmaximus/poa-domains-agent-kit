"""Single-use HMAC confirmation tokens, allowlisted staged actions, and resume signing."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import KitConfig
from .guards import atomic_rename_pop, file_lock
from .http import atomic_write_bytes, atomic_write_json, read_json


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _secret_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "confirm_secret"


def _store_path(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    return (state_dir or cfg.ensure_state_dir()) / "confirm_tokens.json"


def pending_actions_dir(cfg: KitConfig, state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or cfg.ensure_state_dir()) / "pending_actions"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _ensure_secret(cfg: KitConfig, state_dir: Optional[Path] = None) -> bytes:
    sp = _secret_path(cfg, state_dir)
    if sp.is_file():
        raw = sp.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    secret = secrets.token_hex(32).encode("ascii")
    atomic_write_bytes(sp, secret + b"\n", mode=0o600)
    return secret


def canonical_binding(
    *,
    op: str,
    actor: str = "",
    target: str = "",
    amount: str = "",
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a canonical dict binding a confirmation token to exact action parameters."""
    params_hash = hashlib.sha256(canonical_json(params or {}).encode("utf-8")).hexdigest()
    return {
        "op": str(op),
        "actor": str(actor),
        "target": str(target),
        "amount": str(amount),
        "params_hash": params_hash,
    }


def _sign(cfg: KitConfig, payload: Dict[str, Any], state_dir: Optional[Path] = None) -> str:
    secret = _ensure_secret(cfg, state_dir)
    msg = canonical_json(payload).encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def mint_token(
    cfg: KitConfig,
    binding: Dict[str, Any],
    *,
    summary: str = "",
    ttl_s: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    now = int(time.time())
    ttl = int(ttl_s if ttl_s is not None else cfg.default_ttl_s)
    ttl = max(cfg.min_ttl_s, min(cfg.max_ttl_s, ttl))
    token = f"{cfg.token_prefix}{secrets.token_hex(16)}"
    exp = now + ttl
    payload = {"token": token, "binding": binding, "created_at": now, "expires_at": exp, "summary": summary}
    mac = _sign(cfg, payload, state_dir)

    sp = _store_path(cfg, state_dir)
    with file_lock(sp.parent / ".confirm_tokens.lock"):
        store = read_json(sp, {"tokens": {}})
        tokens = {
            k: v for k, v in (store.get("tokens") or {}).items()
            if isinstance(v, dict) and int(v.get("expires_at") or 0) > now
        }
        tokens[token] = {**payload, "mac": mac}
        atomic_write_json(sp, {"tokens": tokens})
    return {"confirm_token": token, "ttl_s": ttl, "expires_at": exp, "summary": summary}


def verify_and_consume(
    cfg: KitConfig,
    token: Optional[str],
    binding: Dict[str, Any],
    *,
    min_age_s: int = 0,
    state_dir: Optional[Path] = None,
) -> Tuple[bool, str, str]:
    tok = str(token or "").strip()
    if not tok or not tok.startswith(cfg.token_prefix):
        return False, "MISSING_OR_INVALID_TOKEN", "Confirmation token missing or malformed."
    sp = _store_path(cfg, state_dir)
    with file_lock(sp.parent / ".confirm_tokens.lock"):
        store = read_json(sp, {"tokens": {}})
        tokens = store.get("tokens") if isinstance(store.get("tokens"), dict) else {}
        rec = tokens.get(tok)
        if not isinstance(rec, dict):
            return False, "TOKEN_NOT_FOUND", "Confirmation token expired, cancelled, or already used."
        now = int(time.time())
        if int(rec.get("expires_at") or 0) <= now:
            tokens.pop(tok, None)
            atomic_write_json(sp, {"tokens": tokens})
            return False, "TOKEN_EXPIRED", "Confirmation token expired — run dry-run again."
        payload = {k: rec.get(k) for k in ("token", "binding", "created_at", "expires_at", "summary")}
        expected_mac = _sign(cfg, payload, state_dir)
        if not hmac.compare_digest(expected_mac, str(rec.get("mac") or "")):
            return False, "TOKEN_TAMPERED", "Confirmation token signature check failed."
        if canonical_json(rec.get("binding")) != canonical_json(binding):
            return False, "BINDING_MISMATCH", "Parameters changed since dry-run — re-run dry-run to re-approve."
        if int(min_age_s) > 0:
            age_s = max(0, now - int(rec.get("created_at") or now))
            if age_s < int(min_age_s):
                return False, "CONFIRM_TOO_FAST", f"Confirmation too fast ({age_s}s < {int(min_age_s)}s) — wait a moment."
        tokens.pop(tok, None)
        atomic_write_json(sp, {"tokens": tokens})
    return True, "OK", "Confirmed."


def require_button_confirm_enabled(cfg: KitConfig, *, state_dir: Optional[Path] = None) -> bool:
    """
    Return True when dry-run stdout must omit raw confirm tokens so agents/scripts
    cannot self-approve — approval must come from a Telegram inline button tap.
    """
    env_v = os.environ.get(cfg.require_button_confirm_env)
    if env_v is not None:
        return env_v.strip().lower() in ("1", "true", "yes", "on")
    return ((state_dir or cfg.ensure_state_dir()) / "require_button_confirm").is_file()


def public_confirm_fields(
    cfg: KitConfig,
    token_info: Dict[str, Any],
    *,
    staged: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fields safe to emit in `--dry-run` JSON (redacts raw token when button-only gate is enabled)."""
    if staged and require_button_confirm_enabled(cfg, state_dir=state_dir):
        return {
            "confirm_token_redacted": "staged_for_telegram_button",
            "approval_required": (
                "Telegram inline button tap required (auto-confirm disabled). "
                "Re-run with --notify if buttons were not sent, then STOP and wait for user tap."
            ),
        }
    return {"confirm_token": token_info["confirm_token"]}


def list_pending(
    cfg: KitConfig,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    cur = int(now if now is not None else time.time())
    store = read_json(_store_path(cfg, state_dir), {"tokens": {}})
    out: List[Dict[str, Any]] = []
    for rec in (store.get("tokens") or {}).values():
        if not isinstance(rec, dict):
            continue
        exp = int(rec.get("expires_at") or 0)
        if exp <= cur:
            continue
        binding = rec.get("binding") or {}
        out.append({
            "op": binding.get("op"),
            "actor": binding.get("actor"),
            "target": binding.get("target"),
            "amount": binding.get("amount"),
            "summary": rec.get("summary") or "",
            "expires_at": exp,
            "expires_in_s": max(0, exp - cur),
        })
    out.sort(key=lambda r: int(r["expires_at"]))
    return {"ok": True, "pending": out}


def stage_pending_action(
    cfg: KitConfig,
    *,
    token: str,
    script: str,
    argv: List[str],
    summary: str,
    kind: str = "spend",
    op: str = "",
    actor: str = "",
    target: str = "",
    amount: str = "",
    expires_at: Optional[int] = None,
    background: bool = False,
    no_stage: bool = False,
    state_dir: Optional[Path] = None,
) -> Optional[Path]:
    """
    Stage an allowlisted action for zero-LLM inline button approval.
    Pass `no_stage=True` from automated internal scripts so they never pollute pending approvals.
    """
    if no_stage:
        return None
    if cfg.allowed_staged_scripts and script not in cfg.allowed_staged_scripts:
        return None
    if not cfg.allowed_staged_scripts:
        return None
    now = int(time.time())
    aid = secrets.token_hex(6)
    rec = {
        "action_id": aid,
        "token": token,
        "script": script,
        "argv": [str(a) for a in argv],
        "summary": summary,
        "kind": kind,
        "op": op,
        "actor": actor,
        "target": target,
        "amount": amount,
        "background": bool(background),
        "created_at": now,
        "expires_at": int(expires_at if expires_at is not None else (now + cfg.default_ttl_s)),
    }
    p = pending_actions_dir(cfg, state_dir) / f"{aid}.json"
    atomic_write_json(p, rec)
    return p


def list_pending_actions(
    cfg: KitConfig,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Return non-expired staged action metadata with raw confirm tokens stripped."""
    cur = int(now if now is not None else time.time())
    d = pending_actions_dir(cfg, state_dir)
    out: List[Dict[str, Any]] = []
    for p in d.glob("*.json"):
        rec = read_json(p, None)
        if not isinstance(rec, dict):
            continue
        exp = int(rec.get("expires_at") or 0)
        if exp <= cur:
            p.unlink(missing_ok=True)
            continue
        safe = {k: v for k, v in rec.items() if k != "token"}
        safe["expires_in_s"] = max(0, exp - cur)
        out.append(safe)
    out.sort(key=lambda r: int(r.get("created_at") or 0), reverse=True)
    return out


def load_latest_pending_action(
    cfg: KitConfig,
    *,
    kind: str = "any",
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    cur = int(now if now is not None else time.time())
    d = pending_actions_dir(cfg, state_dir)
    cands: List[Dict[str, Any]] = []
    for p in d.glob("*.json"):
        rec = read_json(p, None)
        if not isinstance(rec, dict):
            continue
        if int(rec.get("expires_at") or 0) <= cur:
            p.unlink(missing_ok=True)
            continue
        if kind in ("", "any") or str(rec.get("kind") or "") == kind:
            cands.append(rec)
    cands.sort(key=lambda r: int(r.get("created_at") or 0), reverse=True)
    return cands[0] if cands else None


def pop_pending_action(cfg: KitConfig, action_id: str, *, state_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    safe_id = "".join(c for c in str(action_id) if c.isalnum())
    if not safe_id:
        return None
    p = pending_actions_dir(cfg, state_dir) / f"{safe_id}.json"
    rec = atomic_rename_pop(p)
    return rec if isinstance(rec, dict) else None


def cancel_all(cfg: KitConfig, *, state_dir: Optional[Path] = None) -> int:
    sp = _store_path(cfg, state_dir)
    with file_lock(sp.parent / ".confirm_tokens.lock"):
        store = read_json(sp, {"tokens": {}})
        cnt = len((store.get("tokens") or {})) if isinstance(store, dict) else 0
        atomic_write_json(sp, {"tokens": {}})
    d = pending_actions_dir(cfg, state_dir)
    for p in d.glob("*.json"):
        p.unlink(missing_ok=True)
        cnt += 1
    return cnt


def sign_resume_record(
    cfg: KitConfig,
    *,
    job_id: str,
    cmd: str,
    binding: Dict[str, Any],
    argv: List[str],
    state_file: str,
    state_dir: Optional[Path] = None,
) -> str:
    return _sign(
        cfg,
        {"job_id": job_id, "cmd": cmd, "binding": binding, "argv": [str(a) for a in argv], "state_file": state_file},
        state_dir,
    )


def verify_resume_record(
    cfg: KitConfig,
    rec: Dict[str, Any],
    binding: Optional[Dict[str, Any]] = None,
    *,
    state_dir: Optional[Path] = None,
) -> Tuple[bool, str, str]:
    payload = {
        "job_id": rec.get("job_id"),
        "cmd": rec.get("cmd"),
        "binding": rec.get("binding"),
        "argv": [str(a) for a in (rec.get("argv") or [])],
        "state_file": rec.get("state_file"),
    }
    expected = _sign(cfg, payload, state_dir)
    if not hmac.compare_digest(expected, str(rec.get("resume_mac") or "")):
        return False, "RESUME_TAMPERED", "Resume ticket signature mismatch."
    if binding is not None and canonical_json(rec.get("binding")) != canonical_json(binding):
        return False, "RESUME_BINDING_MISMATCH", "Resume ticket binding mismatch."
    return True, "OK", "Resume ticket verified."
