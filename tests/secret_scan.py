#!/usr/bin/env python3
"""Zero-leak secret scanner — blocks pushing any API keys, bot tokens, or private keys."""

import re
import sys
from pathlib import Path

PATTERNS = [
    ("VENICE_KEY", re.compile(r"VENICE_(?:ADMIN|INFERENCE)_KEY_[A-Za-z0-9_-]{12,}")),
    ("POA_HOSTED_KEY", re.compile(r"\bpk_[A-Za-z0-9_-]{16,}\b")),
    ("POA_TRACKER_LINK_TOKEN", re.compile(r"\bpoalnk_[A-Za-z0-9_-]{16,}\b")),
    ("POA_TRACKER_SESSION_TOKEN", re.compile(r"\bpoases_[A-Za-z0-9_-]{16,}\b")),
    ("TG_BOT_TOKEN", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("OPENSSH_KEY", re.compile(r"BEGIN OPENSSH PRIVATE KEY")),
    ("WALLET_PRIVKEY", re.compile(r'"privkey"\s*:\s*"[1-9A-HJ-NP-Za-km-z]{32,}"')),
]

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}


def scan_repo(root: Path) -> int:
    hits = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        # Skip the test file's own synthetic redaction test line
        if p.name in ("test_crypto_and_keygen.py", "test_tracker.py", "secret_scan.py"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for idx, line in enumerate(text.splitlines(), start=1):
            if "REPLACE_ME" in line or "<REDACTED" in line:
                continue
            for label, rx in PATTERNS:
                if rx.search(line):
                    hits.append(f"{p.relative_to(root)}:{idx} [{label}]")
    if hits:
        print("SECRET SCAN FAILED:")
        for h in hits:
            print("  -", h)
        return 1
    print(f"SECRET SCAN PASSED ({root})")
    return 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    sys.exit(scan_repo(target))
