"""Configuration and environment loading for hermes-tg-kit."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


def load_env_file(path: Path) -> Dict[str, str]:
    """Parse a simple KEY=VALUE .env file without mutating os.environ."""
    out: Dict[str, str] = {}
    if not path.is_file():
        return out
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip("'\"")
            if k and v:
                out[k] = v
    except Exception:
        pass
    return out


def merge_profile_env(
    *,
    profile_env_path: Optional[Path] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, str]:
    """Merge os.environ with optional profile/state .env files (os.environ wins)."""
    env = dict(os.environ)
    candidates: List[Optional[Path]] = [
        profile_env_path,
        Path(os.environ["HERMES_PROFILE_ENV"]) if os.environ.get("HERMES_PROFILE_ENV") else None,
        (state_dir / ".env") if state_dir else None,
    ]
    for cand in candidates:
        if not cand:
            continue
        for k, v in load_env_file(cand).items():
            if k not in env:
                env[k] = v
    return env


@dataclass
class KitConfig:
    """Generic per-agent configuration injected into hermes-tg-kit modules."""

    app_name: str = "agent"
    callback_prefix: str = "htk"
    token_prefix: str = "htk1_"
    state_dir: Path = field(default_factory=lambda: Path(os.environ.get("HERMES_TG_KIT_HOME") or (Path.home() / ".hermes-tg-kit")))
    bot_token_env: Tuple[str, ...] = ("TELEGRAM_BOT_TOKEN",)
    chat_id_env: Tuple[str, ...] = ("TELEGRAM_HOME_CHANNEL", "TELEGRAM_CHAT_ID")
    allowed_users_env: Tuple[str, ...] = ("TELEGRAM_ALLOWED_USERS", "TELEGRAM_HOME_CHANNEL", "TELEGRAM_CHAT_ID")
    require_button_confirm_env: str = "HTK_REQUIRE_BUTTON_CONFIRM"
    profile_env_path: Optional[Path] = None
    allowed_staged_scripts: Tuple[str, ...] = ()
    process_markers: Tuple[Tuple[str, str], ...] = ()
    default_ttl_s: int = 180
    min_ttl_s: int = 60
    max_ttl_s: int = 900
    control_expiry_s: int = 6 * 3600
    active_job_stale_s: int = 7200
    default_banner_sections: Tuple[str, ...] = ("service", "network", "updates")

    def __post_init__(self) -> None:
        self.callback_prefix = self.callback_prefix.rstrip(":")
        self.state_dir = Path(self.state_dir).expanduser()

    def ensure_state_dir(self) -> Path:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except Exception:
            pass
        return self.state_dir

    def env(self) -> Dict[str, str]:
        return merge_profile_env(profile_env_path=self.profile_env_path, state_dir=self.state_dir)

    def resolve_telegram_credentials(
        self,
        *,
        bot_token: Optional[str] = None,
        chat_id: Optional[str] = None,
    ) -> Tuple[str, str]:
        env = self.env()
        tok = (bot_token or "").strip()
        if not tok:
            for key in self.bot_token_env:
                if env.get(key):
                    tok = env[key].strip()
                    break
        cid = (chat_id or "").strip()
        if not cid:
            for key in self.chat_id_env:
                if env.get(key):
                    cid = env[key].strip()
                    break
        return tok, cid

    def allowed_users(self) -> Set[str]:
        env = self.env()
        allowed: Set[str] = set()
        for key in self.allowed_users_env:
            raw = str(env.get(key) or "")
            for tok in raw.split(","):
                s = tok.strip()
                if s:
                    allowed.add(s)
        return allowed
