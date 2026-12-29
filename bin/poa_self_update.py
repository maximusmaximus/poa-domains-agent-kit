#!/usr/bin/env python3
"""
poa_self_update.py — Upstream Domain Service Sync & Inference-Powered Self-Updater.

Keeps `poa-domains-agent` tooling and skills continuously synchronized with upstream
`https://github.com/maximusmaximus/poa-domains` and live `https://poadomains.link`:
1. `check` — Mirrors upstream `maximusmaximus/poa-domains`, probes live `/v1/capabilities`,
   `/v1/escrow/capabilities`, and MCP `tools/list`, and detects new commits, actions,
   pricing rules, MCP tools, or error codes.
2. `sync-docs` — Regenerates `skills/poa-domains/references/UPSTREAM_PROTOCOL.md` directly
   from live capabilities + upstream docs/errors.json and refreshes Hermes skill snapshots.
3. `apply` — Uses this agent's own uncensored Venice inference (`abliteration-abliterated-model-large-v2`
   with `deepseek-v4-1-flash-1017-uncensored` fallback) + full upstream diff & repo context
   to update `skills/` and `bin/` tooling safely behind strict path/security allowlists,
   full `unittest` + `secret_scan.py` validation, automatic git rollback on failure,
   local git commit (+ push when deploy key is writable), live skill/SOUL sync, and
   settings-preserving safe restart + auto-resume.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import py_compile
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import redact_secrets
from poa_domains_cli import (
    ORIGIN,
    TITLE_ACTIONS,
    fetch_capabilities,
    fetch_escrow_capabilities,
    mcp_call,
    rest_request,
)
from poa_http import http_request_json
from poa_notify import _load_profile_env, update_status_banner
from poa_plan_builder import (
    DEFAULT_PLANNER_MODEL,
    UNCENSORED_MODEL_ALLOWLIST,
    assert_uncensored_model,
)
from poa_tx_guard import inspect_escrow_pin_drift

DEFAULT_SELF_UPDATE_MODEL = "deepseek-v4-1-flash-1017-uncensored"
DEFAULT_FALLBACK_MODEL = "glm-5-3-flash-uncensored"


class TransientUpstreamError(RuntimeError):
    """Raised when live upstream endpoints experience transient network/5xx blips after retries."""


TRANSIENT_ERR_MARKERS = (
    "http 0",
    "http 429",
    "http 500",
    "http 502",
    "http 503",
    "http 504",
    "timed out",
    "timeout",
    "connection reset",
    "temporary failure",
    "name or service not known",
    "unreachable",
)

UPSTREAM_REPO_URL = os.environ.get(
    "POA_UPSTREAM_REPO_URL",
    "https://github.com/maximusmaximus/poa-domains.git",
)
REPO_ROOT = Path(__file__).resolve().parent.parent

# Strict edit allowlist for autonomous inference-driven repo updates.
# NEVER allows touching .env, wallets, confirm/crypto/keys/resume/self-update guards, or secret_scan.
ALLOWED_EXACT_PATHS = frozenset({
    "SOUL.md",
    "README.md",
    "bin/poa_domains_cli.py",
    "bin/poa_batch.py",
    "bin/poa_http.py",
    "skills/poa-domains/SKILL.md",
    "skills/poa-complex-orders/SKILL.md",
    "skills/poa-telegram-ux/SKILL.md",
    "skills/poa-keys/SKILL.md",
    "skills/poa-domains/references/UPSTREAM_PROTOCOL.md",
})

ALLOWED_PREFIXES = (
    "skills/poa-domains/references/",
)

FORBIDDEN_EDIT_PATTERNS = (
    r"sk-[a-zA-Z0-9_-]{20,}",
    r"VENICE_API_KEY\s*=\s*\S+",
    r"TELEGRAM_BOT_TOKEN\s*=\s*\S+",
    r"pk_[a-zA-Z0-9]{16,}",
    r"gpt-4|gpt-5|claude-|gemini-|llama-3\.3-70b-instruct",
)

# Files that warrant deterministic UPSTREAM_PROTOCOL.md sync (excludes internal poa-compat.json pin bumps)
PROTOCOL_RELEVANT_PREFIXES = (
    "docs/",
    "errors.json",
    "src/escrow",
    "src/registry",
    "src/mcp",
    "src/api",
    "src/http",
    "src/coupon",
    "tools/",
)

# Narrower set of user-facing API/schema/error changes that justify calling Venice LLM inference
INFERENCE_RELEVANT_PREFIXES = (
    "docs/API.md",
    "docs/ESCROW.md",
    "docs/MCP.md",
    "docs/NEW-NAME-CHECKOUT.md",
    "docs/CART",
    "docs/COUPON",
    "errors.json",
    "src/mcp",
    "src/api",
    "src/coupon",
)


def upstream_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "upstream"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def upstream_repo_dir(state_dir: Optional[Path] = None) -> Path:
    return upstream_dir(state_dir) / "poa-domains"


def sync_state_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "upstream_sync_state.json"


@contextlib.contextmanager
def _self_update_lock(state_dir: Optional[Path] = None) -> Iterator[None]:
    """Serialize concurrent upstream mirror/self-update runs across CLI & systemd timers."""
    lock_path = (state_dir or get_state_dir()) / ".self_update.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        yield
        return
    with open(lock_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            try:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass


def load_sync_state(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = sync_state_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {}


def save_sync_state(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    p = sync_state_path(state_dir)
    tmp = p.parent / f".us_tmp_{os.getpid()}.json"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def is_allowed_edit_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if ".." in norm.split("/") or norm.startswith("/"):
        return False
    if norm in ALLOWED_EXACT_PATHS:
        return True
    if any(norm.startswith(pref) for pref in ALLOWED_PREFIXES):
        return True
    return False


def validate_edit_safety(rel_path: str, find_text: str, replace_text: str) -> Tuple[bool, str]:
    """Fail-closed guardrail ensuring self-updates NEVER weaken approval/model/secret invariants."""
    if not is_allowed_edit_path(rel_path):
        return False, f"PATH_NOT_ALLOWLISTED: {rel_path}"
    for pat in FORBIDDEN_EDIT_PATTERNS:
        if re.search(pat, replace_text, flags=re.IGNORECASE):
            return False, f"FORBIDDEN_PATTERN_IN_EDIT: {pat}"
    # Prevent deleting critical security / approval gates
    if rel_path == "bin/poa_domains_cli.py":
        for guard_tok in ("verify_and_consume", "mint_token"):
            if guard_tok in find_text and guard_tok not in replace_text:
                return False, f"SECURITY_GUARD_REMOVAL_BLOCKED: {guard_tok}"
    if rel_path == "SOUL.md":
        for guard_tok in ("1,000 POA", "clarify"):
            if guard_tok in find_text and guard_tok not in replace_text:
                return False, f"SOUL_SAFETY_RULE_REMOVAL_BLOCKED: {guard_tok}"
    return True, "OK"


def _run(cmd: List[str], *, cwd: Optional[Path] = None, timeout: int = 120) -> Tuple[int, str, str]:
    p = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def sync_upstream_mirror(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Clone or fast-forward local shallow mirror of upstream `maximusmaximus/poa-domains`."""
    mirror = upstream_repo_dir(state_dir)
    if not (mirror / ".git").is_dir():
        rc, out, err = _run(
            ["git", "clone", "--depth", "60", "--single-branch", "--branch", "main", UPSTREAM_REPO_URL, str(mirror)],
            timeout=180,
        )
        if rc != 0:
            raise RuntimeError(f"Failed to clone upstream poa-domains: {err or out}")
    else:
        rc, out, err = _run(["git", "-C", str(mirror), "fetch", "--depth", "60", "origin", "main"], timeout=120)
        if rc != 0:
            raise RuntimeError(f"Failed to fetch upstream poa-domains: {err or out}")
        _run(["git", "-C", str(mirror), "reset", "--hard", "origin/main"], timeout=30)

    _, head_sha, _ = _run(["git", "-C", str(mirror), "rev-parse", "HEAD"])
    _, short_sha, _ = _run(["git", "-C", str(mirror), "rev-parse", "--short", "HEAD"])
    _, head_subject, _ = _run(["git", "-C", str(mirror), "log", "-1", "--pretty=%s"])
    return {
        "mirror_dir": str(mirror),
        "head_sha": head_sha,
        "short_sha": short_sha,
        "head_subject": head_subject,
    }


def _is_transient_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(m in msg for m in TRANSIENT_ERR_MARKERS)


def _fetch_with_retry(
    fn: Any,
    label: str,
    *,
    attempts: int = 3,
    backoff_s: Tuple[float, ...] = (2.0, 5.0),
) -> Any:
    """Retry transient HTTP 0/5xx/timeout errors before raising TransientUpstreamError."""
    last_exc: Optional[Exception] = None
    for idx in range(max(1, int(attempts))):
        try:
            return fn()
        except Exception as exc:
            last_exc = exc
            if not _is_transient_error(exc):
                raise
            if idx + 1 < attempts:
                delay = backoff_s[min(idx, len(backoff_s) - 1)] if backoff_s else 2.0
                time.sleep(delay)
    raise TransientUpstreamError(f"{label} temporarily unavailable after {attempts} attempts: {last_exc}")


def fetch_live_protocol_snapshot() -> Dict[str, Any]:
    """Read live `/v1/capabilities`, `/v1/escrow/capabilities`, and MCP `tools/list` with retry."""
    caps = _fetch_with_retry(fetch_capabilities, "/v1/capabilities")
    ec = _fetch_with_retry(fetch_escrow_capabilities, "/v1/escrow/capabilities")
    rc_mcp, mcp_resp, _ = http_request_json(
        "POST",
        f"{ORIGIN}/mcp",
        body={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        },
        timeout=20.0,
    )
    mcp_tools: List[Dict[str, str]] = []
    if rc_mcp == 200 and isinstance(mcp_resp, dict):
        for t in ((mcp_resp.get("result") or {}).get("tools") or []):
            if isinstance(t, dict) and t.get("name"):
                mcp_tools.append({
                    "name": str(t["name"]),
                    "description": str(t.get("description") or "").splitlines()[0][:180],
                })

    enabled_actions = list((((caps.get("surface") or {}).get("rest") or {}).get("enabledSigningActions") or []))
    action_schemas = caps.get("actions") if isinstance(caps.get("actions"), dict) else {}
    coupon_cfg = caps.get("coupon") if isinstance(caps.get("coupon"), dict) else {}

    return {
        "fetched_at": int(time.time()),
        "origin": ORIGIN,
        "schemaVersion": caps.get("schemaVersion"),
        "policyHash": caps.get("policyHash"),
        "registryId": caps.get("registryId"),
        "enabledSigningActions": enabled_actions,
        "actionSchemas": action_schemas,
        "coupon": coupon_cfg,
        "escrow": {
            "enabled": ec.get("enabled"),
            "paused": ec.get("paused"),
            "held": ec.get("held"),
            "holdReason": ec.get("holdReason"),
            "freshness": ec.get("freshness") if isinstance(ec.get("freshness"), dict) else None,
            "minListingPrice": ec.get("minListingPrice"),
            "couponMinListingPrice": ec.get("couponMinListingPrice"),
            "newNamePrices": (ec.get("newNameCheckout") or {}).get("prices"),
            "subnameMinPrice": (ec.get("subnameSales") or {}).get("minPrice"),
            "limits": ec.get("limits"),
        },
        "mcpTools": mcp_tools,
    }


def detect_protocol_drift(
    mirror_info: Dict[str, Any],
    snapshot: Dict[str, Any],
    *,
    state_dir: Optional[Path] = None,
    check_pins: bool = True,
) -> Dict[str, Any]:
    """Compare upstream git HEAD + live capabilities against local state & CLI support."""
    st = load_sync_state(state_dir)
    prev_sha = str(st.get("last_synced_sha") or "")
    head_sha = mirror_info["head_sha"]
    mirror = Path(mirror_info["mirror_dir"])

    new_commits: List[str] = []
    changed_files: List[str] = []
    protocol_files: List[str] = []
    inference_files: List[str] = []
    if prev_sha and prev_sha != head_sha:
        rc, log_out, _ = _run(["git", "-C", str(mirror), "log", "--oneline", f"{prev_sha}..{head_sha}"])
        if rc == 0 and log_out:
            new_commits = log_out.splitlines()[:30]
        rc_d, diff_names, _ = _run(["git", "-C", str(mirror), "diff", "--name-only", f"{prev_sha}..{head_sha}"])
        if rc_d == 0 and diff_names:
            changed_files = diff_names.splitlines()
            protocol_files = [
                f for f in changed_files
                if any(f.startswith(p) for p in PROTOCOL_RELEVANT_PREFIXES)
            ]
            inference_files = [
                f for f in changed_files
                if any(f.startswith(p) for p in INFERENCE_RELEVANT_PREFIXES)
            ]
    elif not prev_sha:
        _, log_out, _ = _run(["git", "-C", str(mirror), "log", "-10", "--oneline"])
        new_commits = log_out.splitlines()

    live_actions = set(snapshot.get("enabledSigningActions") or [])
    missing_title_actions = sorted(live_actions - set(TITLE_ACTIONS))
    policy_changed = bool(st.get("last_policy_hash")) and st.get("last_policy_hash") != snapshot.get("policyHash")

    esc_snap = snapshot.get("escrow") if isinstance(snapshot.get("escrow"), dict) else None
    pin_drift = inspect_escrow_pin_drift(
        ec=esc_snap,
        mirror_dir=mirror,
        state_dir=state_dir,
        fetch_network=check_pins,
        timeout=5.0,
    )
    # Pin drift between minepoa.com and the Cloudflare Worker is flagged explicitly so `check`
    # never reports "no drift", while keeping `needs_update` / `needs_inference` strictly for
    # local agent/skill changes (preventing wasted Venice inference on a Worker repin).
    protocol_pin_drift = bool(pin_drift.get("drifted") or pin_drift.get("mirror_vs_node_drift"))

    needs_inference = bool(
        missing_title_actions
        or policy_changed
        or inference_files
    )
    needs_update = bool(
        needs_inference
        or protocol_files
        or (not prev_sha)
    )
    return {
        "prev_sha": prev_sha[:10] if prev_sha else None,
        "head_sha": head_sha,
        "short_sha": mirror_info["short_sha"],
        "head_subject": mirror_info["head_subject"],
        "new_commit_count": len(new_commits),
        "new_commits": new_commits[:15],
        "protocol_files_changed": protocol_files[:25],
        "inference_files_changed": inference_files[:25],
        "missing_title_actions": missing_title_actions,
        "policy_changed": policy_changed,
        "protocol_pin_drift": protocol_pin_drift,
        "pin_drift": pin_drift,
        "action_required": "redeploy_worker_pins" if protocol_pin_drift else None,
        "needs_inference": needs_inference,
        "needs_update": needs_update,
    }


def render_upstream_protocol_reference(
    mirror_info: Dict[str, Any],
    snapshot: Dict[str, Any],
    *,
    mirror_dir: Optional[Path] = None,
) -> str:
    """Build deterministic markdown reference embedded in `skills/poa-domains/references/UPSTREAM_PROTOCOL.md`."""
    mirror = mirror_dir or Path(mirror_info["mirror_dir"])
    recent_commits = []
    rc, log_out, _ = _run(["git", "-C", str(mirror), "log", "-12", "--oneline"])
    if rc == 0 and log_out:
        recent_commits = log_out.splitlines()

    error_codes: List[str] = []
    err_json = mirror / "errors.json"
    if err_json.is_file():
        try:
            ed = json.loads(err_json.read_text(encoding="utf-8"))
            rows = ed.get("errors") if isinstance(ed, dict) else ed
            if isinstance(rows, dict):
                error_codes = sorted(rows.keys())
            elif isinstance(rows, list):
                error_codes = sorted(str(r.get("code")) for r in rows if isinstance(r, dict) and r.get("code"))
        except Exception:
            pass

    esc = snapshot.get("escrow") or {}
    coupon = snapshot.get("coupon") or {}
    prices = esc.get("newNamePrices") or {}
    lines = [
        "# Upstream `poadomains.link` Live Protocol Reference (Auto-Synced)",
        "",
        f"- **Upstream Commit:** `{mirror_info['short_sha']}` (`{mirror_info['head_subject']}`)",
        f"- **Policy Hash:** `{snapshot.get('policyHash') or 'unknown'}`",
        f"- **Registry ID:** `{snapshot.get('registryId') or 'unknown'}`",
        f"- **Pricing:** Standard `{prices.get('standard', '100.000000')}` POA · Premium `{prices.get('premium', '1000.000000')}` POA · Min Listing `{esc.get('minListingPrice', '100.000000')}` POA · Coupon Min Listing `{esc.get('couponMinListingPrice') or coupon.get('minListingPrice', '50.000000')}` POA · Subname Min `{esc.get('subnameMinPrice', '100.000000')}` POA",
        "",
        "## Enabled Registry Signing Actions",
    ]
    action_schemas = snapshot.get("actionSchemas") or {}
    for act in snapshot.get("enabledSigningActions") or []:
        fields = action_schemas.get(act) or []
        lines.append(f"- `{act}`: `{', '.join(str(x) for x in fields)}`")

    if coupon:
        lines.extend([
            "",
            "## Coupon Rules",
            f"- Root: `{coupon.get('root', 'coupon')}` · Min Resale Listing: `{coupon.get('minListingPrice', '50.000000')}` POA · Scope: `{coupon.get('redemptionScope', 'standard-root')}`",
        ])

    lines.extend(["", "## Live MCP Tools (`https://poadomains.link/mcp`)"])
    for t in snapshot.get("mcpTools") or []:
        lines.append(f"- `{t['name']}` — {t['description']}")

    if error_codes:
        lines.extend([
            "",
            f"## Documented Error Codes ({len(error_codes)})",
            ", ".join(f"`{c}`" for c in error_codes[:80]),
        ])

    if recent_commits:
        lines.extend(["", "## Recent Upstream Commits (`maximusmaximus/poa-domains`)"])
        for c in recent_commits:
            lines.append(f"- `{c}`")

    return "\n".join(lines).strip() + "\n"


def write_protocol_reference(
    mirror_info: Dict[str, Any],
    snapshot: Dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
    state_dir: Optional[Path] = None,
) -> Path:
    ref_path = repo_root / "skills" / "poa-domains" / "references" / "UPSTREAM_PROTOCOL.md"
    ref_path.parent.mkdir(parents=True, exist_ok=True)
    content = render_upstream_protocol_reference(mirror_info, snapshot)
    ref_path.write_text(content, encoding="utf-8")
    snap_path = upstream_dir(state_dir) / "live_protocol_snapshot.json"
    snap_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return ref_path


def _call_venice_inference_for_edits(
    *,
    drift: Dict[str, Any],
    snapshot: Dict[str, Any],
    upstream_diff_excerpt: str,
    repo_context: Dict[str, str],
    model: str = DEFAULT_SELF_UPDATE_MODEL,
) -> Dict[str, Any]:
    """Ask the agent's own uncensored Venice model to propose surgical repo/skill updates."""
    env = _load_profile_env()
    api_key = (env.get("VENICE_API_KEY") or env.get("OPENAI_API_KEY") or "").strip()
    base_url = (env.get("VENICE_BASE_URL") or "https://api.venice.ai/api/v1").rstrip("/")
    if not api_key:
        raise RuntimeError("VENICE_API_KEY not found in environment or profile .env.")

    system_prompt = (
        "You are the self-maintenance engineer for the PoA Domains Hermes Agent repo.\n"
        "Upstream `maximusmaximus/poa-domains` has new protocol/tooling commits. Review the diff, "
        "live capabilities snapshot, and current local skill/CLI files, and output ONLY valid JSON:\n"
        '{"summary": "<1 concise plain-English sentence>", "edits": [{"path": "<rel_path>", "find": "<exact existing snippet>", "replace": "<replacement snippet>"}]}\n'
        "Rules:\n"
        "1. ONLY edit files from this exact allowlist: skills/poa-domains/SKILL.md, skills/poa-complex-orders/SKILL.md, "
        "SOUL.md, bin/poa_domains_cli.py, bin/poa_batch.py, bin/poa_http.py.\n"
        "2. If no code or skill edits are needed beyond the auto-generated UPSTREAM_PROTOCOL.md, return {\"summary\": \"No additional code edits needed.\", \"edits\": []}.\n"
        "3. Keep edits minimal, surgical, and backwards-compatible. NEVER remove --dry-run, confirm_token, "
        "verify_and_consume, >1,000 POA inline clarify rules, or uncensored Venice model rules.\n"
        "4. Each `find` string MUST match the exact text in the provided file verbatim."
    )
    user_payload = {
        "upstream_drift": drift,
        "live_protocol": {
            "enabledSigningActions": snapshot.get("enabledSigningActions"),
            "actionSchemas": snapshot.get("actionSchemas"),
            "coupon": snapshot.get("coupon"),
            "escrow": snapshot.get("escrow"),
        },
        "upstream_diff_excerpt": upstream_diff_excerpt[:14000],
        "current_files": repo_context,
    }

    candidates = [model]
    if DEFAULT_FALLBACK_MODEL not in candidates:
        candidates.append(DEFAULT_FALLBACK_MODEL)

    last_err = ""
    for mdl in candidates:
        assert_uncensored_model(mdl)
        rc, resp, _ = http_request_json(
            "POST",
            f"{base_url}/chat/completions",
            body={
                "model": mdl,
                "temperature": 0.1,
                "max_tokens": 4096,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
                ],
            },
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            timeout=120.0,
        )
        if rc == 200 and isinstance(resp, dict):
            choices = resp.get("choices") or []
            if choices:
                raw = str(((choices[0].get("message") or {}).get("content")) or "").strip()
                # Extract JSON block if wrapped in markdown fences
                m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", raw, flags=re.DOTALL)
                if m:
                    raw = m.group(1)
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("edits"), list):
                    parsed["model_used"] = mdl
                    return parsed
        last_err = f"HTTP {rc}: {redact_secrets(str(resp)[:220])}"
    raise RuntimeError(f"Venice self-update inference failed: {last_err}")


def run_repo_verification(repo_root: Path = REPO_ROOT) -> Tuple[bool, str]:
    """Fail-closed validation gate: py_compile + full unittest suite + zero-leak secret scan."""
    py = str(Path.home() / ".hermes" / "hermes-agent" / "venv" / "bin" / "python")
    if not (Path(py).is_file() and os.access(py, os.X_OK)):
        py = sys.executable

    for pyf in sorted((repo_root / "bin").glob("*.py")) + sorted((repo_root / "tests").glob("*.py")):
        try:
            py_compile.compile(str(pyf), doraise=True)
        except Exception as e:
            return False, f"py_compile failed on {pyf.name}: {e}"

    rc_t, out_t, err_t = _run([py, "-m", "unittest", "discover", "-s", str(repo_root / "tests")], cwd=repo_root, timeout=120)
    if rc_t != 0:
        return False, f"unit tests failed: {(err_t or out_t)[-400:]}"

    rc_s, out_s, err_s = _run([py, str(repo_root / "tests" / "secret_scan.py"), str(repo_root)], cwd=repo_root, timeout=30)
    if rc_s != 0:
        return False, f"secret_scan failed: {(err_s or out_s)[-300:]}"

    return True, "All syntax, unit test, and secret-scan checks PASSED."


def apply_verified_edits(
    edits: List[Dict[str, Any]],
    *,
    repo_root: Path = REPO_ROOT,
) -> Tuple[bool, List[str], str]:
    """Apply allowlisted search-and-replace edits transactionally; rollback all on any failure."""
    applied_files: List[str] = []
    originals: Dict[Path, bytes] = {}
    try:
        for ed in edits:
            rel = str(ed.get("path") or "").strip()
            find_s = str(ed.get("find") or "")
            rep_s = str(ed.get("replace") or "")
            if not rel or not find_s:
                continue
            ok_safe, reason = validate_edit_safety(rel, find_s, rep_s)
            if not ok_safe:
                raise RuntimeError(reason)
            target = (repo_root / rel).resolve()
            if not str(target).startswith(str(repo_root.resolve())):
                raise RuntimeError(f"PATH_ESCAPE_BLOCKED: {rel}")
            if not target.is_file():
                raise RuntimeError(f"FILE_NOT_FOUND: {rel}")
            if target not in originals:
                originals[target] = target.read_bytes()
            text = target.read_text(encoding="utf-8")
            if find_s not in text:
                raise RuntimeError(f"FIND_ANCHOR_NOT_FOUND in {rel}")
            target.write_text(text.replace(find_s, rep_s, 1), encoding="utf-8")
            if rel not in applied_files:
                applied_files.append(rel)
        return True, applied_files, "Applied cleanly"
    except Exception as e:
        for p, raw in originals.items():
            try:
                p.write_bytes(raw)
            except Exception:
                pass
        return False, [], str(e)


def cmd_check(args: argparse.Namespace) -> int:
    mirror_info = sync_upstream_mirror()
    snapshot = fetch_live_protocol_snapshot()
    drift = detect_protocol_drift(mirror_info, snapshot)
    print(json.dumps({"ok": True, "upstream": mirror_info, "drift": drift}, indent=2))
    return 0


def sync_skills_from_parent_repo(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """
    Pull any skills published in the parent public `maximusmaximus/poa-domains` repo
    (under `skills/<name>/SKILL.md` or `skills/<name>/references/`) into local `skills/`.
    Strictly read-only fetch; never overwrites local `.env`, wallets, or safety guards.
    """
    mirror = (state_dir or get_state_dir()) / "upstream" / "poa-domains"
    src_skills = mirror / "skills"
    if not src_skills.is_dir():
        return {"ok": True, "synced_files": 0, "source": str(UPSTREAM_REPO_URL), "note": "No skills/ directory in parent repo yet."}
    dst_skills = REPO_ROOT / "skills"
    synced: List[str] = []
    for item in sorted(src_skills.rglob("*")):
        if not item.is_file() or ".git" in item.parts:
            continue
        rel = item.relative_to(src_skills)
        # Strict allowlist: markdown/json reference & SKILL.md files only
        if item.suffix.lower() not in (".md", ".json"):
            continue
        target = dst_skills / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = item.read_bytes().replace(b"\r\n", b"\n")
        if not target.exists() or target.read_bytes() != raw:
            target.write_bytes(raw)
            synced.append(str(rel))
    return {"ok": True, "synced_files": len(synced), "files": synced, "source": str(UPSTREAM_REPO_URL)}


def cmd_sync_docs(args: argparse.Namespace) -> int:
    mirror_info = sync_upstream_mirror()
    snapshot = fetch_live_protocol_snapshot()
    ref_path = write_protocol_reference(mirror_info, snapshot)
    skills_res = sync_skills_from_parent_repo()
    # Refresh live skill snapshot & symlinks without restarting gateway
    setup_sh = REPO_ROOT / "bin" / "poa_agent_setup.sh"
    if setup_sh.is_file():
        _run(["bash", str(setup_sh), "--update-soul"], timeout=30)
    st = load_sync_state()
    st["last_docs_sync_at"] = int(time.time())
    st["last_policy_hash"] = snapshot.get("policyHash")
    st["last_seen_sha"] = mirror_info["head_sha"]
    st["last_parent_skills_synced"] = skills_res.get("synced_files", 0)
    save_sync_state(st)
    print(json.dumps({
        "ok": True,
        "reference_file": str(ref_path),
        "upstream_sha": mirror_info["short_sha"],
        "policy_hash": snapshot.get("policyHash"),
        "parent_skills_sync": skills_res,
    }, indent=2))
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    """Full self-update cycle: sync upstream -> refresh protocol ref -> optional Venice inference edits -> verify -> commit -> live sync."""
    mirror_info = sync_upstream_mirror()
    snapshot = fetch_live_protocol_snapshot()
    drift = detect_protocol_drift(mirror_info, snapshot)

    if not drift["needs_update"] and not args.force:
        out_noop: Dict[str, Any] = {
            "ok": True,
            "updated": False,
            "upstream_sha": mirror_info["short_sha"],
            "protocol_pin_drift": bool(drift.get("protocol_pin_drift")),
            "note": (
                f"Agent tooling matches upstream mirror, but live PoA protocol pins do not match "
                f"({(drift.get('pin_drift') or {}).get('detail') or 'registry Worker repin required'})."
                if drift.get("protocol_pin_drift")
                else "Already synchronized with upstream poa-domains."
            ),
        }
        if drift.get("protocol_pin_drift"):
            out_noop["action_required"] = "redeploy_worker_pins"
            out_noop["pin_drift"] = drift.get("pin_drift")
        print(json.dumps(out_noop, indent=2))
        return 0

    # Snapshot git HEAD before making any changes
    rc_head, prev_sha, _ = _run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"])
    has_git = rc_head == 0 and bool(prev_sha)

    # Always refresh auto-generated UPSTREAM_PROTOCOL.md and pull any parent-repo skills/
    write_protocol_reference(mirror_info, snapshot)
    skills_sync = sync_skills_from_parent_repo()

    inference_summary = "Refreshed upstream protocol reference."
    applied_files: List[str] = ["skills/poa-domains/references/UPSTREAM_PROTOCOL.md"]
    for rel_f in skills_sync.get("files") or []:
        applied_files.append(f"skills/{rel_f}")
    model_used = None

    if not args.docs_only and (drift.get("needs_inference") or args.force):
        mirror = Path(mirror_info["mirror_dir"])
        st = load_sync_state()
        prev_up = str(st.get("last_synced_sha") or "")
        diff_excerpt = ""
        if prev_up and prev_up != mirror_info["head_sha"]:
            _, diff_excerpt, _ = _run(
                ["git", "-C", str(mirror), "diff", "--stat", f"{prev_up}..{mirror_info['head_sha']}", "--", "docs/", "errors.json", "src/"],
                timeout=30,
            )
            _, doc_diff, _ = _run(
                ["git", "-C", str(mirror), "diff", "-U2", f"{prev_up}..{mirror_info['head_sha']}", "--", "docs/API.md", "docs/ESCROW.md", "docs/MCP.md", "docs/NEW-NAME-CHECKOUT.md"],
                timeout=30,
            )
            diff_excerpt = (diff_excerpt + "\n\n" + doc_diff)[:14000]
        else:
            diff_excerpt = "\n".join(drift["new_commits"])

        repo_context: Dict[str, str] = {}
        for rel, cap in (
            ("skills/poa-domains/SKILL.md", 6000),
            ("skills/poa-complex-orders/SKILL.md", 4000),
            ("SOUL.md", 5000),
            ("bin/poa_domains_cli.py", 5000),
        ):
            fp = REPO_ROOT / rel
            if fp.is_file():
                repo_context[rel] = fp.read_text(encoding="utf-8")[:cap]

        try:
            proposal = _call_venice_inference_for_edits(
                drift=drift,
                snapshot=snapshot,
                upstream_diff_excerpt=diff_excerpt,
                repo_context=repo_context,
                model=args.model,
            )
            model_used = proposal.get("model_used")
            if proposal.get("summary"):
                inference_summary = str(proposal["summary"])
            edits = proposal.get("edits") or []
            if edits:
                ok_ed, edited_paths, ed_msg = apply_verified_edits(edits, repo_root=REPO_ROOT)
                if not ok_ed:
                    # Keep the clean UPSTREAM_PROTOCOL.md update, log skipped inference edits cleanly
                    inference_summary = f"Refreshed protocol docs (skipped proposed edits: {ed_msg})."
                else:
                    for p in edited_paths:
                        if p not in applied_files:
                            applied_files.append(p)
        except Exception as e:
            inference_summary = f"Refreshed protocol docs (inference skipped: {redact_secrets(str(e))[:140]})."

    # Fail-closed verification gate
    ok_ver, ver_msg = run_repo_verification(REPO_ROOT)
    if not ok_ver:
        if has_git:
            _run(["git", "-C", str(REPO_ROOT), "checkout", "--", "."])
        print(json.dumps({"ok": False, "rolled_back": True, "error": ver_msg}, indent=2))
        return 2

    # Commit locally if tracked/allowed files changed
    committed_sha = None
    pushed = False
    push_note = ""
    if has_git:
        _, gst, _ = _run(["git", "-C", str(REPO_ROOT), "status", "--porcelain"])
        if gst:
            for rel in applied_files:
                if (REPO_ROOT / rel).exists():
                    _run(["git", "-C", str(REPO_ROOT), "add", rel])
            rc_diff, _, _ = _run(["git", "-C", str(REPO_ROOT), "diff", "--cached", "--quiet"])
            if rc_diff != 0:
                commit_msg = f"sync(upstream): align skills & tooling with poa-domains@{mirror_info['short_sha']}"
                rc_c, _, _ = _run(["git", "-C", str(REPO_ROOT), "commit", "-m", commit_msg])
                if rc_c == 0:
                    _, committed_sha, _ = _run(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"])
                    if not args.no_push:
                        rc_p, _, err_p = _run(["git", "-C", str(REPO_ROOT), "push", "origin", "main"], timeout=30)
                        pushed = rc_p == 0
                        if not pushed:
                            push_note = "local commit kept (deploy key is read-only)" if "read only" in err_p.lower() else err_p[:120]

    # Live-sync SOUL + skills (zero-downtime)
    setup_sh = REPO_ROOT / "bin" / "poa_agent_setup.sh"
    if setup_sh.is_file():
        _run(["bash", str(setup_sh), "--update-soul"], timeout=30)

    # Save updated sync state
    st = load_sync_state()
    st["last_synced_sha"] = mirror_info["head_sha"]
    st["last_synced_short"] = mirror_info["short_sha"]
    st["last_policy_hash"] = snapshot.get("policyHash")
    st["last_updated_at"] = int(time.time())
    st["last_summary"] = inference_summary
    save_sync_state(st)

    # Optional safe restart (preserves settings + resumes interrupted jobs!)
    restarted = False
    if args.restart_if_needed and any(f.startswith(("config/", "systemd/")) for f in applied_files):
        rs = REPO_ROOT / "bin" / "poa_restart_safe.sh"
        if rs.is_file():
            rc_r, _, _ = _run(["bash", str(rs), "--no-notify"], timeout=60)
            restarted = rc_r == 0

    out = {
        "ok": True,
        "updated": True,
        "upstream_sha": mirror_info["short_sha"],
        "applied_files": applied_files,
        "summary": inference_summary,
        "model_used": model_used,
        "committed_sha": committed_sha,
        "pushed": pushed,
        "push_note": push_note,
        "restarted_gateway": restarted,
    }
    print(json.dumps(out, indent=2))

    if args.notify and (drift["new_commit_count"] > 0 or drift["missing_title_actions"] or drift["policy_changed"]):
        update_status_banner(
            section="sync",
            detail=f"Synced with poadomains.link ({mirror_info['short_sha']})",
            severity=0,
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Upstream poa-domains Sync & Self-Update Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("check", help="Check upstream poa-domains and live capabilities for drift")
    sub.add_parser("sync-docs", help="Refresh skills/poa-domains/references/UPSTREAM_PROTOCOL.md from live + upstream")

    p_ap = sub.add_parser("apply", help="Sync upstream, run optional Venice inference edits, test, commit & live-sync")
    p_ap.add_argument("--force", action="store_true", help="Run even if upstream SHA has not changed")
    p_ap.add_argument("--docs-only", action="store_true", help="Only refresh UPSTREAM_PROTOCOL.md without calling LLM")
    p_ap.add_argument("--model", default=DEFAULT_SELF_UPDATE_MODEL, help="Uncensored Venice model for self-update edits")
    p_ap.add_argument("--no-push", action="store_true", help="Skip git push origin main")
    p_ap.add_argument("--restart-if-needed", action="store_true", help="Safely restart gateway if config/systemd changed")
    p_ap.add_argument("--notify", action="store_true", help="Send a concise plain-English Telegram update")

    args = parser.parse_args()
    try:
        with _self_update_lock():
            if args.cmd == "check":
                return cmd_check(args)
            if args.cmd == "sync-docs":
                return cmd_sync_docs(args)
            if args.cmd == "apply":
                return cmd_apply(args)
        return 1
    except TransientUpstreamError as e:
        print(json.dumps({"ok": True, "skipped": True, "transient_network_error": redact_secrets(str(e))}, indent=2))
        return 0
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
