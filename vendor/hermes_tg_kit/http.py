"""Minimal stdlib HTTP JSON helper, IPv4 TLS failover, formatting safety, and secret redaction."""

from __future__ import annotations

import html as _html
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_TG_LEN = 3800
_RETRYABLE_STATUS = frozenset({0, 429, 500, 502, 503, 504})

_SECRET_PATTERNS = (
    re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:gh[pousr]|sk|pk|tok|api|ses|lnk)_[A-Za-z0-9_-]{16,}\b", re.I),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bVENICE_[A-Z0-9_]*KEY_[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(passphrase|cookie|token|secret|mnemonic|seed)\s*[:=]\s*\S+"),
    re.compile(r"https://[^/\s:@]+:[^/\s@]{16,}@"),
    re.compile(r"\b[0-9a-fA-F]{64}\b"),
)


def redact_secrets(text: str) -> str:
    """Mask Telegram bot tokens, prefixed API secrets, credential assignments, PEM blocks, and 64-hex keys."""
    out = str(text or "")
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def unescape_text(text: str) -> str:
    """Convert shell-encoded \\n / \\r / \\t sequences into real whitespace (up to 3 passes) and scrub secrets."""
    s = str(text or "")
    for _ in range(3):
        if r"\n" not in s and r"\r" not in s and r"\t" not in s:
            break
        s = s.replace(r"\r\n", "\n").replace(r"\n", "\n").replace(r"\r", "\n").replace(r"\t", "  ")
    return redact_secrets(s)


def truncate_utf8(text: str, max_bytes: int = 64) -> str:
    """Truncate text to at most max_bytes UTF-8 bytes without splitting multi-byte characters."""
    raw = str(text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return str(text or "")
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def chunk_text(text: str, limit: int = MAX_TG_LEN) -> List[str]:
    """Split long text on line boundaries so each chunk fits comfortably within Telegram's 4096-char limit."""
    s = str(text or "")
    lim = max(1, int(limit))
    if len(s) <= lim:
        return [s]
    chunks: List[str] = []
    cur = ""
    for line in s.splitlines(keepends=True):
        if len(cur) + len(line) > lim:
            if cur:
                chunks.append(cur.rstrip("\n"))
                cur = ""
            while len(line) > lim:
                chunks.append(line[:lim])
                line = line[lim:]
        cur += line
    if cur:
        chunks.append(cur.rstrip("\n"))
    return chunks or [""]


def markdown_to_telegram_html(text: str) -> str:
    """
    Convert common Markdown (**bold**, *bold*, _italic_, `code`, fenced code, [label](url))
    into safe Telegram HTML while preserving snake_case identifiers untouched.
    """
    clean = str(text or "")
    if not clean:
        return ""
    placeholders: List[str] = []

    def _stash(frag: str) -> str:
        idx = len(placeholders)
        placeholders.append(frag)
        return f"\x00TGPH{idx}\x00"

    def _fence(m: re.Match[str]) -> str:
        return _stash(f"<pre>{_html.escape(m.group(1).strip())}</pre>")

    work = re.sub(r"```(?:[a-zA-Z0-9_+-]+)?\n(.*?)```", _fence, clean, flags=re.DOTALL)
    work = re.sub(r"`([^`\n]+)`", lambda m: _stash(f"<code>{_html.escape(m.group(1))}</code>"), work)
    work = re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        lambda m: _stash(f'<a href="{_html.escape(m.group(2), quote=True)}">{_html.escape(m.group(1))}</a>'),
        work,
    )
    work = _html.escape(work)
    work = re.sub(r"\*\*([^*\n]+?)\*\*", r"<b>\1</b>", work)
    work = re.sub(r"(?<!\w)\*([^*\n]+?)\*(?!\w)", r"<b>\1</b>", work)
    work = re.sub(r"(?<!\w)_([^_\n]+?)_(?!\w)", r"<i>\1</i>", work)
    for idx, frag in enumerate(placeholders):
        work = work.replace(f"\x00TGPH{idx}\x00", frag)
    return work


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write raw bytes with restrictive permissions (temp file + os.replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp_{os.getpid()}_{secrets.token_hex(4)}"
    tmp.write_bytes(data)
    try:
        os.chmod(tmp, mode)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except Exception:
        pass


def atomic_write_json(path: Path, data: Any, *, mode: int = 0o600) -> None:
    """Atomically write JSON with restrictive permissions (temp file + os.replace)."""
    atomic_write_bytes(path, (json.dumps(data, indent=2) + "\n").encode("utf-8"), mode=mode)


def read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


class _PinnedIPv4HTTPSConnection(http.client.HTTPSConnection):
    """Connect to a resolved IPv4 literal while preserving full TLS SNI + hostname certificate verification."""

    def __init__(
        self,
        ip: str,
        server_hostname: str,
        *,
        port: int = 443,
        timeout: float = 15.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(ip, port=port, timeout=timeout, context=context or ssl.create_default_context())
        self._ip = ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._server_hostname)


def _resolve_ipv4_hosts(hostname: str, port: int = 443) -> List[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    out: List[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip and ip not in out:
            out.append(ip)
    return out


def _decode_json_body(raw: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return {"raw": redact_secrets(raw[:400])}


def _http_once_raw(
    method: str,
    url: str,
    *,
    body_bytes: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 15,
    ipv4_failover: bool = True,
) -> Tuple[int, Any, Dict[str, str]]:
    req_headers = {"User-Agent": "hermes-tg-kit/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), _decode_json_body(raw), hdrs
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), _decode_json_body(raw), hdrs
    except Exception as exc:
        last_err = redact_secrets(str(exc)[:200])

    parsed = urllib.parse.urlsplit(url)
    if ipv4_failover and parsed.scheme == "https" and parsed.hostname:
        port = parsed.port or 443
        target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        ctx = ssl.create_default_context()
        for ip in _resolve_ipv4_hosts(parsed.hostname, port)[:2]:
            conn: Optional[_PinnedIPv4HTTPSConnection] = None
            try:
                conn = _PinnedIPv4HTTPSConnection(ip, parsed.hostname, port=port, timeout=timeout, context=ctx)
                conn_headers = dict(req_headers)
                conn_headers["Host"] = parsed.hostname
                conn_headers["Connection"] = "close"
                if body_bytes is not None:
                    conn_headers["Content-Length"] = str(len(body_bytes))
                conn.request(method.upper(), target, body=body_bytes, headers=conn_headers)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", errors="replace")
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                return int(resp.status), _decode_json_body(raw), hdrs
            except Exception as exc:
                last_err = redact_secrets(str(exc)[:200])
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
    return 0, {"error": last_err}, {}


def _retry_delay_s(code: int, data: Any, attempt: int, base_backoff: float = 0.8) -> float:
    if code == 429 and isinstance(data, dict):
        params = data.get("parameters")
        if isinstance(params, dict) and params.get("retry_after") is not None:
            try:
                return min(10.0, max(0.1, float(params["retry_after"])))
            except Exception:
                pass
    return min(5.0, base_backoff * (attempt + 1))


def http_request_raw(
    method: str,
    url: str,
    *,
    body_bytes: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 15,
    retries: int = 1,
    ipv4_failover: bool = True,
) -> Tuple[int, Any, Dict[str, str]]:
    """Bounded HTTP request with verified-TLS IPv4 failover and retry/retry_after backoff."""
    attempts = max(1, int(retries))
    code, data, hdrs = 0, {"error": "uninitialized"}, {}
    for attempt in range(attempts):
        code, data, hdrs = _http_once_raw(
            method,
            url,
            body_bytes=body_bytes,
            headers=headers,
            timeout=timeout,
            ipv4_failover=ipv4_failover,
        )
        if code not in _RETRYABLE_STATUS or attempt >= attempts - 1:
            break
        time.sleep(_retry_delay_s(code, data, attempt))
    return code, data, hdrs


def http_request_json(
    method: str,
    url: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 15,
    retries: int = 1,
    ipv4_failover: bool = True,
) -> Tuple[int, Any, Dict[str, str]]:
    """Perform a bounded HTTP JSON request returning (status_code, decoded_body, lower_headers)."""
    req_headers = dict(headers) if headers else {}
    data: Optional[bytes] = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    return http_request_raw(
        method,
        url,
        body_bytes=data,
        headers=req_headers,
        timeout=timeout,
        retries=retries,
        ipv4_failover=ipv4_failover,
    )
