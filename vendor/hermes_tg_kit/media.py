"""Zero-dependency multipart Telegram media helpers with delivery receipts & ordered delivery.

Ported from sprayland-agent-kit/bin/spray_notify.py and hermes-video/src/telegram/gateway.py.
Replaces `curl` subprocesses with pure stdlib multipart/form-data uploads.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import secrets
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import KitConfig
from .http import redact_secrets


def build_multipart_body(
    fields: Dict[str, str],
    *,
    file_field: str,
    file_name: str,
    file_bytes: bytes,
    content_type: Optional[str] = None,
) -> Tuple[bytes, str]:
    """Encode form fields plus one binary upload into a multipart/form-data payload."""
    boundary = f"----HermesTgKit{secrets.token_hex(8)}"
    mime = content_type or mimetypes.guess_type(file_name)[0] or "application/octet-stream"
    safe_name = file_name.replace('"', "_").replace("\r", "_").replace("\n", "_")
    body = bytearray()
    for k, v in fields.items():
        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
        body.extend(str(v).encode("utf-8"))
        body.extend(b"\r\n")
    body.extend(f"--{boundary}\r\n".encode("utf-8"))
    body.extend(f'Content-Disposition: form-data; name="{file_field}"; filename="{safe_name}"\r\n'.encode("utf-8"))
    body.extend(f"Content-Type: {mime}\r\n\r\n".encode("utf-8"))
    body.extend(file_bytes)
    body.extend(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def verify_media_delivered(res: Any) -> Tuple[bool, Optional[int]]:
    """Verify Telegram media API succeeded (requiring result.message_id > 0 when result is a dict)."""
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    result = res.get("result")
    if isinstance(result, dict):
        mid = result.get("message_id")
        if isinstance(mid, int) and mid > 0:
            return True, mid
        return False, None
    return True, None


def record_media_receipt(
    cfg: KitConfig,
    file_path: Path,
    file_bytes: bytes,
    chat_id: str,
    message_id: Optional[int],
    *,
    kind: str = "photo",
    state_dir: Optional[Path] = None,
    max_entries: int = 100,
) -> None:
    """Append a compact SHA-256 delivery receipt (capped at max_entries, mode 0o600)."""
    try:
        sd = state_dir or cfg.ensure_state_dir()
        if not sd.exists():
            return
        ledger = sd / "media_receipts.jsonl"
        entry = json.dumps({
            "ts": int(time.time()),
            "kind": kind,
            "message_id": message_id,
            "chat_id": str(chat_id),
            "file": file_path.name,
            "sha256": hashlib.sha256(file_bytes).hexdigest()[:16],
        })
        lines: List[str] = []
        if ledger.is_file():
            lines = [ln for ln in ledger.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()][-(max_entries - 1):]
        lines.append(entry)
        ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(ledger, 0o600)
        except OSError:
            pass
    except Exception:
        pass


def _post_multipart(token: str, method: str, body: bytes, content_type: str, *, timeout: int = 45) -> Dict[str, Any]:
    url = f"https://api.telegram.org/bot{token}/{method}"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": content_type, "User-Agent": "hermes-tg-kit/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return {"ok": False, "http_status": int(exc.code), "error": redact_secrets(raw[:300])}
    except Exception as exc:
        return {"ok": False, "error": redact_secrets(str(exc)[:200])}


def _send_media(
    cfg: KitConfig,
    *,
    method: str,
    file_field: str,
    file_path: str | Path,
    caption: str = "",
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    parse_mode: Optional[str] = None,
    silent: bool = False,
    timeout: int = 45,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    tok, cid = cfg.resolve_telegram_credentials(bot_token=bot_token, chat_id=chat_id)
    p = Path(file_path)
    if not tok or not cid:
        return {"ok": False, "error": "Missing Telegram bot token or chat ID"}
    if not p.is_file():
        return {"ok": False, "error": f"File not found: {p.name}"}
    fields: Dict[str, str] = {"chat_id": str(cid)}
    if caption:
        fields["caption"] = redact_secrets(caption)[:1020]
    if parse_mode:
        fields["parse_mode"] = parse_mode
    if silent:
        fields["disable_notification"] = "true"
    if inline_rows:
        fields["reply_markup"] = json.dumps({"inline_keyboard": inline_rows})
    file_bytes = p.read_bytes()
    body, ctype = build_multipart_body(fields, file_field=file_field, file_name=p.name, file_bytes=file_bytes)
    res = _post_multipart(tok, method, body, ctype, timeout=timeout)
    ok, mid = verify_media_delivered(res)
    if ok:
        record_media_receipt(cfg, p, file_bytes, str(cid), mid, kind=file_field, state_dir=state_dir)
    return res


def send_photo(
    cfg: KitConfig,
    photo_path: str | Path,
    caption: str = "",
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    parse_mode: Optional[str] = None,
    silent: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Upload a photo via stdlib multipart/form-data with optional inline buttons and receipt logging."""
    return _send_media(
        cfg,
        method="sendPhoto",
        file_field="photo",
        file_path=photo_path,
        caption=caption,
        inline_rows=inline_rows,
        parse_mode=parse_mode,
        silent=silent,
        timeout=35,
        state_dir=state_dir,
        bot_token=bot_token,
        chat_id=chat_id,
    )


def send_document(
    cfg: KitConfig,
    doc_path: str | Path,
    caption: str = "",
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    parse_mode: Optional[str] = None,
    silent: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Upload any file/document via stdlib multipart/form-data with optional inline buttons."""
    return _send_media(
        cfg,
        method="sendDocument",
        file_field="document",
        file_path=doc_path,
        caption=caption,
        inline_rows=inline_rows,
        parse_mode=parse_mode,
        silent=silent,
        timeout=60,
        state_dir=state_dir,
        bot_token=bot_token,
        chat_id=chat_id,
    )


def send_video(
    cfg: KitConfig,
    video_path: str | Path,
    caption: str = "",
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    parse_mode: Optional[str] = None,
    silent: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Upload an MP4 video clip via stdlib multipart/form-data (zero curl dependency)."""
    return _send_media(
        cfg,
        method="sendVideo",
        file_field="video",
        file_path=video_path,
        caption=caption,
        inline_rows=inline_rows,
        parse_mode=parse_mode,
        silent=silent,
        timeout=120,
        state_dir=state_dir,
        bot_token=bot_token,
        chat_id=chat_id,
    )


def send_photo_then_message(
    cfg: KitConfig,
    photos: Sequence[Tuple[str | Path, str]],
    text: str,
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    silent: bool = False,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deliver every preview photo BEFORE sending the follow-up message/buttons.
    Hard-aborts without sending text or buttons if ANY photo upload fails so users never
    receive approval buttons referencing an image that failed to arrive.
    """
    from .notify import send_inline

    if not photos:
        return {"ok": False, "photos_sent": 0, "photos_total": 0, "message_sent": False, "error": "No preview photos provided."}

    photo_message_ids: List[Optional[int]] = []
    for idx, (photo_path, caption) in enumerate(photos):
        pr = send_photo(
            cfg,
            photo_path,
            caption=caption,
            silent=silent,
            state_dir=state_dir,
            bot_token=bot_token,
            chat_id=chat_id,
        )
        delivered, mid = verify_media_delivered(pr)
        if not delivered:
            err = (pr.get("error") if isinstance(pr, dict) else None) or "sendPhoto failed"
            return {
                "ok": False,
                "photos_sent": len(photo_message_ids),
                "photos_total": len(photos),
                "photo_message_ids": photo_message_ids,
                "message_sent": False,
                "error": f"Preview photo {idx + 1} of {len(photos)} failed ({err}). Follow-up message was NOT sent.",
            }
        photo_message_ids.append(mid)

    msg_res = send_inline(
        cfg,
        text,
        inline_rows=inline_rows,
        silent=silent,
        bot_token=bot_token,
        chat_id=chat_id,
    )
    msg_ok = bool(isinstance(msg_res, dict) and msg_res.get("ok"))
    msg_id = (msg_res.get("result") or {}).get("message_id") if isinstance(msg_res, dict) else None
    return {
        "ok": msg_ok,
        "photos_sent": len(photo_message_ids),
        "photos_total": len(photos),
        "photo_message_ids": photo_message_ids,
        "message_sent": msg_ok,
        "message_id": msg_id,
        "error": None if msg_ok else ((msg_res.get("error") if isinstance(msg_res, dict) else None) or "sendMessage failed"),
    }
