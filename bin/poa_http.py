#!/usr/bin/env python3
"""
poa_http.py — Fast IPv4-First Pooled HTTP Client & Clean Human Display Formatters.

Eliminates two major Raspberry Pi latency bottlenecks observed in production:
1. Broken/blackholed IPv6 routes causing 10-15s ConnectTimeout stalls per request before IPv4 fallback.
2. Fresh TCP+TLS handshakes on every API call (especially 40+ wallet balance sweeps & status checks).

Also provides consistent human-readable formatting (`100 POA`, `4,000 POA`, `8fb8a1…afbd1`)
while keeping exact 6-decimal strings inside signed packets and API payloads.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_crypto import redact_secrets

DEFAULT_USER_AGENT = "poa-domains-agent/1.1"
_FORCE_IPV4 = os.environ.get("POA_FORCE_IPV4", "1").strip().lower() not in ("0", "false", "no")

_ORIG_GETADDRINFO = socket.getaddrinfo
_IPV4_PATCHED = False
_PATCH_LOCK = threading.Lock()


def enable_ipv4_first() -> None:
    """Prefer IPv4 addresses first (with IPv6 fallback only if no IPv4 exists)."""
    global _IPV4_PATCHED
    if not _FORCE_IPV4:
        return
    with _PATCH_LOCK:
        if _IPV4_PATCHED:
            return

        def _ipv4_first_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            if family == socket.AF_INET6:
                return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)
            res = _ORIG_GETADDRINFO(host, port, family, type, proto, flags)
            v4 = [r for r in res if r[0] == socket.AF_INET]
            return v4 if v4 else res

        socket.getaddrinfo = _ipv4_first_getaddrinfo  # type: ignore[assignment]
        _IPV4_PATCHED = True


enable_ipv4_first()

try:
    import requests as _requests  # type: ignore
    from requests.adapters import HTTPAdapter as _HTTPAdapter  # type: ignore
except Exception:
    _requests = None
    _HTTPAdapter = None

_THREAD_LOCAL = threading.local()


def get_session() -> Any:
    """Return a thread-local pooled requests.Session (100% thread-safe across ThreadPoolExecutor)."""
    if _requests is None:
        return None
    s = getattr(_THREAD_LOCAL, "session", None)
    if s is None:
        s = _requests.Session()
        adapter = _HTTPAdapter(pool_connections=16, pool_maxsize=16, max_retries=0)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"})
        _THREAD_LOCAL.session = s
    return s


def http_request_json(
    method: str,
    url: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    raw_data: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 12.0,
) -> Tuple[int, Any, Dict[str, str]]:
    """
    Pooled IPv4-first HTTP JSON request returning `(status_code, parsed_json_or_dict, lower_headers)`.
    Returns status `0` on transport/timeout error (never raises).
    """
    hdrs: Dict[str, str] = {"Accept": "application/json", "User-Agent": DEFAULT_USER_AGENT}
    if headers:
        hdrs.update(headers)
    payload: Optional[bytes] = raw_data
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
        payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    sess = get_session()
    if sess is not None:
        try:
            resp = sess.request(
                method.upper(),
                url,
                data=payload,
                headers=hdrs,
                timeout=(min(5.0, float(timeout)), float(timeout)),
            )
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            txt = resp.text or ""
            if txt.strip():
                try:
                    parsed = json.loads(txt)
                except Exception:
                    parsed = {"raw": redact_secrets(txt[:500])}
            else:
                parsed = {}
            return resp.status_code, parsed, resp_hdrs
        except Exception as e:
            return 0, {"error": redact_secrets(str(e))}, {}

    # Stdlib urllib fallback
    req = urllib.request.Request(url, data=payload, headers=hdrs, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {}), resp_hdrs
    except urllib.error.HTTPError as e:
        resp_hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": redact_secrets(raw[:500])}
        return e.code, parsed, resp_hdrs
    except Exception as e:
        return 0, {"error": redact_secrets(str(e))}, {}


# ── Clean Human Display Formatters (UI text only — never used for signing) ───


def format_poa_human(value: Any) -> str:
    """
    Format a POA amount cleanly for human display:
      '100.000000' -> '100'
      '4000.000000' -> '4,000'
      '0.100000' -> '0.1'
      '1724.137931' -> '1,724.137931'
      '0.000000' -> '0'
    """
    s = str(value or "0").strip().replace(",", "")
    try:
        d = Decimal(s)
    except Exception:
        return str(value)
    if d == 0:
        return "0"
    neg = d < 0
    d = abs(d)
    norm = format(d.normalize(), "f")
    if "." in norm:
        whole, frac = norm.split(".", 1)
        frac = frac.rstrip("0")
        out = f"{int(whole):,}.{frac}" if frac else f"{int(whole):,}"
    else:
        out = f"{int(norm):,}"
    return f"-{out}" if neg else out


def short_id(identifier: Optional[str], head: int = 6, tail: int = 4) -> str:
    """Shorten a 64-char txid/intent or long poa1 address for clean mobile display."""
    if not identifier:
        return ""
    s = str(identifier).strip()
    if len(s) <= head + tail + 2:
        return s
    return f"{s[:head]}…{s[-tail:]}"


def format_eta(seconds: Optional[float]) -> str:
    """
    Format estimated seconds remaining cleanly for terse status updates:
      None / <0 -> ''
      <= 5      -> 'finishing'
      < 60      -> '~45s left'
      < 3600    -> '~4m left'
      >= 3600   -> '~1h 15m left'
    """
    if seconds is None:
        return ""
    try:
        s = float(seconds)
    except Exception:
        return ""
    if s < 0:
        return ""
    if s <= 5:
        return "finishing"
    if s < 60:
        return f"~{int(round(s))}s left"
    mins = int(round(s / 60.0))
    if mins < 60:
        return f"~{max(1, mins)}m left"
    hrs, rem_m = divmod(mins, 60)
    return f"~{hrs}h {rem_m}m left" if rem_m else f"~{hrs}h left"


def format_duration_short(seconds: Optional[float]) -> str:
    """Format elapsed seconds cleanly ('18s', '4m', '1h 12m')."""
    if seconds is None:
        return ""
    try:
        s = max(0.0, float(seconds))
    except Exception:
        return ""
    if s < 60:
        return f"{int(round(s))}s"
    mins = int(round(s / 60.0))
    if mins < 60:
        return f"{mins}m"
    hrs, rem_m = divmod(mins, 60)
    return f"{hrs}h {rem_m}m" if rem_m else f"{hrs}h"


def format_escrow_state_human(ec: Dict[str, Any]) -> Tuple[str, str]:
    """
    Convert raw escrow capability flags into `(icon_and_headline, short_detail)` in plain English.
    Never exposes raw `enabled=True,paused=False,held=False` strings to users.
    """
    if not isinstance(ec, dict):
        return "🔴 Checkout unreachable", "Cannot reach poadomains.link."
    if not ec.get("enabled"):
        return "🔴 Checkout off", "POA checkout is disabled."
    if ec.get("paused"):
        return "⏸️ Checkout paused", "Paused by operator."
    if ec.get("held"):
        fr = ec.get("freshness") if isinstance(ec.get("freshness"), dict) else {}
        hold_code = str(fr.get("code") or ec.get("holdCode") or "").strip().upper()
        reason = str(ec.get("holdReason") or fr.get("reason") or "network freshness hold").strip()
        reason_l = reason.lower()
        if hold_code == "ESCROW_PROTOCOL_CHANGED" or "protocol pins do not match" in reason_l:
            return "⛔ Checkout held (protocol update)", "Waiting for poadomains.link to update protocol pins."
        if hold_code == "ESCROW_NODE_CHAIN" or "network identity did not match" in reason_l:
            return "⛔ Checkout held (network mismatch)", "Public PoA chain identity did not match expected pin."
        if len(reason) > 90:
            reason = reason[:87].rstrip() + "…"
        return "⏳ Checkout on hold", reason
    return "🟢 Checkout live", "Buys, bids, and listings active."


# ── Clean Mobile-First Telegram Card Formatters (Zero Raw Clutter) ───────────


def format_poa_compact(value: Any) -> str:
    """
    Format POA cleanly for human summary cards:
      '80990.900000'  -> '80,990.9'
      '1846.825414'   -> '1,846.83'
      '4800.000000'   -> '4,800'
      '0.900000'      -> '0.9'
      '0.000000'      -> '0'
    Keep `format_poa_human()` for exact payment/bid confirmations.
    """
    s = str(value or "0").strip().replace(",", "")
    try:
        d = Decimal(s)
    except Exception:
        return str(value)
    if d == 0:
        return "0"
    neg = d < 0
    d = abs(d)
    if d >= Decimal("1"):
        q = d.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        norm = format(q.normalize(), "f")
    else:
        norm = format(d.normalize(), "f")
    if "." in norm:
        whole, frac = norm.split(".", 1)
        frac = frac.rstrip("0")
        out = f"{int(whole):,}.{frac}" if frac else f"{int(whole):,}"
    else:
        out = f"{int(norm):,}"
    return f"-{out}" if neg else out


def _micros_to_compact(micros: int) -> str:
    d = Decimal(int(micros)) / Decimal(1_000_000)
    return format_poa_compact(d)


_ALIAS_NUM_RE = re.compile(r"^(.*?)(\d+)$")


def compress_wallet_aliases(aliases: List[str]) -> str:
    """
    Compress sequential numbered wallet aliases cleanly for mobile display:
      ['TG2-05', 'TG2-06', ..., 'TG2-29'] -> 'TG2-05..29'
      ['TG1-01', 'TG1-02', 'TG1-08']      -> 'TG1-01..02, TG1-08'
    """
    if not aliases:
        return ""
    if len(aliases) == 1:
        return aliases[0]

    def _sort_key(a: str) -> Tuple[str, int, str]:
        m = _ALIAS_NUM_RE.match(a)
        if m:
            return (m.group(1), int(m.group(2)), a)
        return (a, -1, a)

    ordered = sorted(aliases, key=_sort_key)
    out: List[str] = []
    i = 0
    while i < len(ordered):
        m = _ALIAS_NUM_RE.match(ordered[i])
        if not m:
            out.append(ordered[i])
            i += 1
            continue
        prefix, num_s = m.group(1), m.group(2)
        width = len(num_s)
        start_n = int(num_s)
        end_n = start_n
        j = i + 1
        while j < len(ordered):
            m2 = _ALIAS_NUM_RE.match(ordered[j])
            if m2 and m2.group(1) == prefix and len(m2.group(2)) == width and int(m2.group(2)) == end_n + 1:
                end_n += 1
                j += 1
            else:
                break
        run_len = j - i
        if run_len >= 3:
            out.append(f"{prefix}{str(start_n).zfill(width)}..{str(end_n).zfill(width)}")
        elif run_len == 2:
            out.append(ordered[i])
            out.append(ordered[i + 1])
        else:
            out.append(ordered[i])
        i = j
    return ", ".join(out)


def format_wallet_groups(
    rows: List[Tuple[str, int]],
    *,
    max_lines: int = 10,
    dust_threshold_micros: int = 10_000_000,
    show_empty: bool = True,
) -> List[str]:
    """Group `(alias, micros)` pairs into crisp sorted bullets with range compression."""
    empty: List[str] = []
    dust: List[Tuple[str, int]] = []
    # lbl -> (max_m, total_m, [aliases])
    buckets: Dict[str, Tuple[int, int, List[str]]] = {}

    for alias, micros in rows:
        m = int(micros or 0)
        if m <= 0:
            empty.append(alias)
        elif dust_threshold_micros > 0 and m < dust_threshold_micros:
            dust.append((alias, m))
        else:
            lbl = _micros_to_compact(m)
            prev_max, prev_sum, prev_list = buckets.get(lbl, (0, 0, []))
            prev_list.append(alias)
            buckets[lbl] = (max(prev_max, m), prev_sum + m, prev_list)

    sorted_buckets = sorted(buckets.items(), key=lambda kv: (-kv[1][0], kv[1][2][0]))
    lines: List[str] = []
    overflow_wallets = 0
    overflow_micros = 0
    for idx, (lbl, (_max_m, sum_m, names)) in enumerate(sorted_buckets):
        if idx < max_lines:
            label_names = compress_wallet_aliases(names)
            if len(names) == 1:
                lines.append(f"• {label_names}: {lbl} POA")
            else:
                lines.append(f"• {label_names} ({len(names)}): {lbl} POA each")
        else:
            overflow_wallets += len(names)
            overflow_micros += sum_m

    if overflow_wallets:
        lines.append(f"• +{overflow_wallets} other wallets: {_micros_to_compact(overflow_micros)} POA")

    tail_parts: List[str] = []
    if dust:
        if len(dust) <= 2:
            dust_s = ", ".join(f"{a} ({_micros_to_compact(m)})" for a, m in dust)
            tail_parts.append(f"Dust: {dust_s}")
        else:
            tail_parts.append(f"{len(dust)} dust ({_micros_to_compact(sum(m for _, m in dust))} POA)")
    if show_empty and empty:
        tail_parts.append(f"{len(empty)} empty")
    if tail_parts:
        lines.append("• " + " · ".join(tail_parts))
    return lines


def format_portfolio_card(
    native_rows: List[Tuple[str, int]],
    escrow_rows: List[Tuple[str, int]],
    *,
    total_native_micros: int,
    total_effective_micros: int,
    total_escrow_avail_micros: int,
    total_escrow_locked_micros: int = 0,
    total_escrow_refund_micros: int = 0,
    wallet_count: int,
    checkpoint_height: Optional[int] = None,
    checkpoint_age_min: Optional[float] = None,
    unreadable_native: int = 0,
    unreadable_escrow: int = 0,
) -> str:
    """Build a single clean, mobile-ready Balances & Escrow card (zero raw code blobs)."""
    grand_total = int(total_native_micros) + int(total_escrow_avail_micros) + int(total_escrow_locked_micros)
    esc_bits = [f"{_micros_to_compact(total_escrow_avail_micros)} POA available"]
    if total_escrow_locked_micros > 0:
        esc_bits.append(f"{_micros_to_compact(total_escrow_locked_micros)} locked")
    if total_escrow_refund_micros > 0:
        esc_bits.append(f"{_micros_to_compact(total_escrow_refund_micros)} refunding")

    lines = [
        f"🪙 Balances & Escrow ({wallet_count} wallets)",
        f"• Native: {_micros_to_compact(total_native_micros)} POA",
        f"• Escrow: {' · '.join(esc_bits)}",
        f"• Total: {_micros_to_compact(grand_total)} POA",
    ]

    # Only mention effective vs snapshot delta when they differ by >= 1 POA
    if abs(int(total_effective_micros) - int(total_native_micros)) >= 1_000_000:
        lines.append(f"• Spendable now: {_micros_to_compact(total_effective_micros)} POA (open-window delta)")

    native_lines = format_wallet_groups(native_rows, max_lines=10, dust_threshold_micros=10_000_000, show_empty=True)
    if native_lines:
        lines.append("")
        lines.append("Native Wallets")
        lines.extend(native_lines)

    nonzero_escrow = [(a, m) for a, m in escrow_rows if int(m or 0) > 0]
    if nonzero_escrow:
        esc_lines = format_wallet_groups(nonzero_escrow, max_lines=8, dust_threshold_micros=0, show_empty=False)
        lines.append("")
        lines.append("Escrow Credit (withdrawable)")
        lines.extend(esc_lines)

    if unreadable_native or unreadable_escrow:
        parts = []
        if unreadable_native:
            parts.append(f"{unreadable_native} native")
        if unreadable_escrow:
            parts.append(f"{unreadable_escrow} escrow")
        lines.append("")
        lines.append(f"⚠️ Partial read: {', '.join(parts)} wallet check(s) timed out — retry for full total.")

    if checkpoint_height and checkpoint_age_min is not None and float(checkpoint_age_min) >= 40.0:
        lines.append("")
        lines.append(f"⏳ Snapshot h{checkpoint_height} is {int(round(float(checkpoint_age_min)))}m old (normal ~30m).")

    return "\n".join(lines)


def format_domains_card(owner_rows: List[Dict[str, Any]], *, max_wallets: int = 12) -> str:
    """Format held domains across 1 or many wallets cleanly for Telegram mobile."""
    holders = [r for r in owner_rows if r.get("names")]
    total_names = sum(len(r.get("names") or []) for r in holders)
    if total_names == 0:
        return "💼 My Domains: none held."
    lines = [f"💼 My Domains ({total_names} across {len(holders)} wallet{'s' if len(holders) != 1 else ''})"]
    for r in sorted(holders, key=lambda x: (-len(x.get("names") or []), str(x.get("wallet") or "")))[:max_wallets]:
        w = r.get("wallet") or short_id(r.get("owner"))
        names = list(r.get("names") or [])
        prim = r.get("primaryName")
        rendered = [f"{n} ⭐" if prim and n == prim else n for n in names[:8]]
        more = f" +{len(names) - 8}" if len(names) > 8 else ""
        lines.append(f"• {w} ({len(names)}): {', '.join(rendered)}{more}")
    if len(holders) > max_wallets:
        rem = sum(len(r.get("names") or []) for r in holders[max_wallets:])
        lines.append(f"• +{len(holders) - max_wallets} more wallets ({rem} domains)")
    return "\n".join(lines)


def format_market_card(items: List[Dict[str, Any]], *, counts: Optional[Dict[str, Any]] = None, phase: str = "live", limit: int = 12) -> str:
    """Format live/queued auctions & fixed-price listings cleanly (1 domain per line)."""
    cnt_bits = []
    if isinstance(counts, dict):
        if counts.get("live"):
            cnt_bits.append(f"{counts['live']} live")
        if counts.get("fixed"):
            cnt_bits.append(f"{counts['fixed']} fixed")
        if counts.get("queued"):
            cnt_bits.append(f"{counts['queued']} queued")
    header = f"🏷️ Market ({' · '.join(cnt_bits)})" if cnt_bits else f"🏷️ Market ({len(items)} {phase})"
    if not items:
        return f"{header}\nNo matching items."
    lines = [header]
    now_ms = int(time.time() * 1000)
    for it in items[:limit]:
        name = it.get("name") or short_id(it.get("id"))
        kind = it.get("kind") or ""
        if kind == "fixed":
            lines.append(f"• {name} — {format_poa_compact(it.get('price'))} POA (fixed)")
        else:
            amt = it.get("high_amount") or it.get("price") or it.get("minimumNextBid")
            nxt = it.get("minimumNextBid")
            closes = it.get("closes")
            eta_bit = ""
            if isinstance(closes, (int, float)) and closes > now_ms:
                eta_bit = f" · {format_eta((closes - now_ms) / 1000.0)}"
            if it.get("awaitingFirstBid"):
                lines.append(f"• {name} — {format_poa_compact(amt)} POA open")
            else:
                lines.append(f"• {name} — {format_poa_compact(amt)} POA (next {format_poa_compact(nxt)}{eta_bit})")
    if len(items) > limit:
        lines.append(f"• +{len(items) - limit} more")
    return "\n".join(lines)


def format_subnames_card(items: List[Dict[str, Any]], *, limit: int = 12) -> str:
    if not items:
        return "🌿 Subdomain Listings: none open."
    lines = [f"🌿 Subdomain Listings ({len(items)})"]
    for it in items[:limit]:
        sold = int(it.get("sold_count") or 0)
        sold_s = f" · {sold} sold" if sold else ""
        lines.append(f"• *.{it.get('parent')} — {format_poa_compact(it.get('price'))} POA{sold_s}")
    if len(items) > limit:
        lines.append(f"• +{len(items) - limit} more")
    return "\n".join(lines)


def format_activity_card(items: List[Dict[str, Any]], *, limit: int = 10) -> str:
    if not items:
        return "📰 Recent Activity: none."
    lines = ["📰 Recent Activity"]
    for it in items[:limit]:
        verb = it.get("verb") or it.get("kind") or ""
        name = it.get("name") or ""
        amt = it.get("amountPoa")
        amt_s = f" · {format_poa_compact(amt)} POA" if amt else ""
        lines.append(f"• {verb} {name}{amt_s}")
    return "\n".join(lines)
