"""Mobile-first plain-English formatters for durations, ETAs, bars, and short IDs."""

from __future__ import annotations

from typing import Optional


def short_id(value: Optional[str], head: int = 6, tail: int = 4) -> str:
    s = str(value or "").strip()
    if len(s) <= head + tail + 2:
        return s
    return f"{s[:head]}…{s[-tail:]}"


def format_duration_short(seconds: Optional[float]) -> str:
    if seconds is None:
        return ""
    s = max(0, int(round(float(seconds))))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        m = s // 60
        rem = s % 60
        return f"{m}m" if rem == 0 or m >= 10 else f"{m}m {rem}s"
    h = s // 3600
    m = (s % 3600) // 60
    return f"{h}h" if m == 0 else f"{h}h {m}m"


def format_eta(seconds: Optional[float], *, max_reasonable_s: float = 72 * 3600) -> str:
    if seconds is None:
        return ""
    s = max(0, int(round(float(seconds))))
    if s == 0:
        return "almost done"
    if max_reasonable_s > 0 and s > max_reasonable_s:
        return ""
    return f"~{format_duration_short(s)} left"


def render_progress_bar(done: int, total: int, width: int = 10) -> str:
    """Render a compact mobile-safe bar: `█████░░░░░ 50%`."""
    tot = max(0, int(total))
    dn = max(0, int(done))
    if tot <= 0:
        return ""
    frac = min(1.0, dn / float(tot))
    filled = int(round(frac * width))
    pct = int(round(frac * 100))
    return f"{'█' * filled}{'░' * (width - filled)} {pct}%"


def estimate_eta_seconds(
    *,
    started_at: float,
    completed_this_run: int,
    remaining_items: int,
    fallback_sec_per_item: float = 15.0,
    now: Optional[float] = None,
) -> float:
    import time

    if remaining_items <= 0:
        return 0.0
    elapsed = max(0.0, (now if now is not None else time.time()) - float(started_at))
    if completed_this_run > 0 and elapsed >= 1.0:
        return (elapsed / float(completed_this_run)) * float(remaining_items)
    return float(remaining_items) * float(fallback_sec_per_item)
