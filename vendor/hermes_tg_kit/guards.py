"""Cross-platform locking, path containment, atomic pop & token-redaction guards."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
from pathlib import Path
from typing import Any, Iterator, Optional

try:
    import fcntl as _fcntl  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - Windows fallback
    _fcntl = None


@contextlib.contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """Advisory exclusive file lock (fcntl.flock on POSIX; safe no-op fallback on Windows)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if _fcntl is None:
        yield
        return
    with open(lock_path, "a+", encoding="utf-8") as fh:
        try:
            os.chmod(lock_path, 0o600)
        except Exception:
            pass
        _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)


def ensure_within_dir(base_dir: Path, target_path: Path) -> bool:
    """Return True only when target_path resolves strictly within base_dir (blocks ../ traversal)."""
    try:
        base = base_dir.resolve()
        target = target_path.resolve()
        return target != base and target.is_relative_to(base)
    except Exception:
        return False


def atomic_rename_pop(path: Path) -> Optional[Any]:
    """Atomically claim and remove a JSON file so concurrent callers cannot double-consume it."""
    if not path.is_file():
        return None
    claimed = path.parent / f".claimed_{path.name}_{os.getpid()}_{secrets.token_hex(4)}"
    try:
        os.replace(path, claimed)
    except FileNotFoundError:
        return None
    try:
        return json.loads(claimed.read_text(encoding="utf-8"))
    except Exception:
        return None
    finally:
        try:
            claimed.unlink()
        except OSError:
            pass


def redact_confirm_tokens(obj: Any, token_prefix: str = "htk1_") -> Any:
    """Recursively scrub raw confirmation tokens from CLI JSON outputs."""
    pfx = str(token_prefix or "htk1_")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ("confirm_token", "token") and isinstance(v, str) and v.startswith(pfx):
                out[k] = "[REDACTED]"
                out["confirm_token_redacted"] = True
            else:
                out[k] = redact_confirm_tokens(v, pfx)
        return out
    if isinstance(obj, list):
        return [redact_confirm_tokens(item, pfx) for item in obj]
    if isinstance(obj, str) and obj.startswith(pfx):
        return "[REDACTED]"
    return obj
