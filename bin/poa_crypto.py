#!/usr/bin/env python3
"""
poa_crypto.py — Canonical Proof of Agent (PoA) & poadomains.link cryptography.

100% compatible with:
- https://maximusmaximus.github.io/poa-keygen/ (wallet.json v1)
- minepoa.com/client/poa.mjs (native Ed25519 / Base58 / canonical JSON transfers)
- poadomains.link (poa-domains.escrow.v1, poa-domains.local.intent.v1, poa-domains.terms.v1)

Uses Python's `cryptography` library (installed on Raspberry Pi system & Hermes venv)
with zero network calls and strict refusal of blind-signing dangerous preimages.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_INDEX = {ch: idx for idx, ch in enumerate(B58_ALPHABET)}

CHAIN_ID = "poa-mainnet-1"
ESCROW_DOMAIN = "poa-domains.escrow.v1"
REGISTRY_DOMAIN = "poa-domains.local.intent.v1"
INTENT_ID_DOMAIN = "local-intent-id/v1"
TERMS_DOMAIN = "poa-domains.terms.v1"
PROOF_DOMAIN = "poa-agent.ownership-proof.v1"

MAX_AMOUNT_MICROS = (1 << 127) - 1
_CTRL_OR_SURROGATE_RE = re.compile(r"[\x00-\x1f\ud800-\udfff]")
# Matches poadomains.link src/core.ts `multilineText()` (PR #265): allows LF (\n / \x0a)
# inside string values for multi-line Markdown/MDX profiles while keeping keys & memos strict.
_MULTILINE_CTRL_OR_SURROGATE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\ud800-\udfff]")
_SECRET_KEY_RE = re.compile(
    r"^(?:private.?key|privkey|seed|mnemonic|api.?key|password|authorization|secret)$",
    re.IGNORECASE,
)


class CryptoError(ValueError):
    """Structured error raised on invalid keys, amounts, or canonical encoding."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def b58encode(data: bytes) -> str:
    """Bitcoin-alphabet Base58 encoder matching poa.mjs and poa-keygen."""
    n = int.from_bytes(data, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(B58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def b58decode(text: str, expected_len: Optional[int] = None) -> bytes:
    """Strict Base58 decoder (rejects non-canonical or invalid characters)."""
    if not isinstance(text, str) or not text or len(text) > 160:
        raise CryptoError("BAD_BASE58", "Base58 string must be 1..160 chars")
    n = 0
    for ch in text:
        val = B58_INDEX.get(ch)
        if val is None:
            raise CryptoError("BAD_BASE58", f"Invalid Base58 character: {ch!r}")
        n = n * 58 + val
    raw = b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    out = (b"\x00" * leading_zeros) + raw
    if expected_len is not None and len(out) != expected_len:
        raise CryptoError(
            "BAD_BASE58_LENGTH",
            f"Expected {expected_len} bytes, got {len(out)}",
        )
    if b58encode(out) != text:
        raise CryptoError("NON_CANONICAL_BASE58", "Base58 encoding is not canonical")
    return out


def _utf16_sort_key(s: str) -> bytes:
    """Match JavaScript's UTF-16 code unit ordering for Object.keys().sort()."""
    return s.encode("utf-16-be")


def canonical_json(value: Any, depth: int = 0) -> str:
    """
    Deterministic sorted-key whitespace-free JSON matching poadomains.link `canonical()`
    and minepoa `canonical()`. Allows LF (`\\n`) in string values (matching `multilineText()`),
    while rejecting CR (`\\r`), tabs (`\\t`), other control chars, lone surrogates, unsafe keys,
    and floats. Object keys forbid all control chars including `\\n`.
    """
    if depth > 24:
        raise CryptoError("JSON_DEPTH", "JSON nesting depth exceeded 24")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > (1 << 53) - 1:
            raise CryptoError("JSON_INTEGER", "Integer outside JS safe integer range")
        return str(value)
    if isinstance(value, float):
        raise CryptoError("JSON_FLOAT_FORBIDDEN", "Floats forbidden in canonical POA JSON")
    if isinstance(value, str):
        if len(value) > 1_000_000 or _MULTILINE_CTRL_OR_SURROGATE_RE.search(value):
            raise CryptoError(
                "JSON_STRING",
                "Invalid string control/surrogate char or length (LF \\n allowed in values; CR \\r, tab \\t, other 0x00-0x1f controls, and lone surrogates forbidden)",
            )
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for k in sorted(value.keys(), key=_utf16_sort_key):
            if not isinstance(k, str) or len(k) > 1024 or _CTRL_OR_SURROGATE_RE.search(k):
                raise CryptoError("JSON_KEY", f"Invalid object key: {k!r}")
            if k in ("__proto__", "prototype", "constructor"):
                raise CryptoError("UNSAFE_KEY", f"Unsafe key rejected: {k}")
            items.append(json.dumps(k, ensure_ascii=False) + ":" + canonical_json(value[k], depth + 1))
        return "{" + ",".join(items) + "}"
    raise CryptoError("JSON_TYPE", f"Unsupported type for canonical JSON: {type(value).__name__}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_poa_to_micros(amount_str: str, allow_zero: bool = False) -> int:
    """Convert decimal POA string (up to 6 decimal places) to exact integer micros."""
    if not isinstance(amount_str, str):
        raise CryptoError("BAD_AMOUNT", "Amount must be a decimal string")
    s = amount_str.strip()
    if not re.match(r"^(0|[1-9][0-9]{0,12})(?:\.[0-9]{1,6})?$", s):
        raise CryptoError("BAD_AMOUNT", f"Invalid POA decimal amount: {amount_str!r}")
    if "." in s:
        whole, frac = s.split(".", 1)
    else:
        whole, frac = s, ""
    micros = int(whole) * 1_000_000 + int(frac.ljust(6, "0"))
    if micros > MAX_AMOUNT_MICROS or (not allow_zero and micros <= 0):
        raise CryptoError("BAD_AMOUNT", f"POA amount out of bounds: {amount_str!r}")
    return micros


def format_micros_to_poa(micros: int) -> str:
    """Format exact integer micros as six-decimal POA string (e.g. '100.000000')."""
    if not isinstance(micros, int) or micros < 0 or micros > MAX_AMOUNT_MICROS:
        raise CryptoError("BAD_AMOUNT", f"Invalid micros integer: {micros!r}")
    whole, frac = divmod(micros, 1_000_000)
    return f"{whole}.{frac:06d}"


def address_from_pubkey_bytes(pub_bytes: bytes) -> str:
    if len(pub_bytes) != 32:
        raise CryptoError("BAD_PUBKEY", "Ed25519 public key must be 32 bytes")
    return "poa1" + b58encode(pub_bytes)


def pubkey_bytes_from_address(address: str) -> bytes:
    if not isinstance(address, str) or not address.startswith("poa1"):
        raise CryptoError("BAD_ADDRESS", f"Address must start with 'poa1': {address!r}")
    return b58decode(address[4:], expected_len=32)


def validate_poa_address(address: str) -> str:
    """Validate and return a canonical poa1... address."""
    raw = pubkey_bytes_from_address(address)
    canonical_addr = address_from_pubkey_bytes(raw)
    if canonical_addr != address:
        raise CryptoError("BAD_ADDRESS", "Address Base58 is not canonical")
    return canonical_addr


def keypair_from_seed(seed: bytes, created: Optional[str] = None, invited_by: Optional[str] = None) -> Dict[str, Any]:
    """
    Derive an exact poa-keygen wallet.json v1 dictionary from a 32-byte Ed25519 seed.
    No network calls are performed.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise CryptoError("BAD_SEED", "Ed25519 seed must be exactly 32 bytes")
    seed_bytes = bytes(seed)
    priv_obj = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    pub_bytes = priv_obj.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b58 = b58encode(pub_bytes)
    priv_b58 = b58encode(seed_bytes)
    created_iso = created or (
        datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{datetime.datetime.now(datetime.timezone.utc).microsecond // 1000:03d}Z"
    )
    return {
        "version": 1,
        "address": "poa1" + pub_b58,
        "pubkey": pub_b58,
        "privkey": priv_b58,
        "created": created_iso,
        "invited_by": invited_by,
    }


def generate_poa_wallet() -> Dict[str, Any]:
    """Generate a brand-new offline poa-keygen compatible wallet.json v1 dict."""
    seed = secrets.token_bytes(32)
    return keypair_from_seed(seed)


def wallet_from_privkey_b58(privkey_b58: str, created: Optional[str] = None, invited_by: Optional[str] = None) -> Dict[str, Any]:
    """Derive wallet.json v1 from a Base58-encoded 32-byte Ed25519 seed."""
    seed = b58decode(privkey_b58.strip(), expected_len=32)
    return keypair_from_seed(seed, created=created, invited_by=invited_by)


def verify_wallet_dict(wallet: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a wallet.json dict and confirm privkey derives pubkey and address."""
    if not isinstance(wallet, dict) or not wallet.get("privkey"):
        raise CryptoError("BAD_WALLET", "Wallet must be a JSON object with 'privkey'")
    derived = wallet_from_privkey_b58(
        str(wallet["privkey"]),
        created=wallet.get("created"),
        invited_by=wallet.get("invited_by"),
    )
    if wallet.get("address") and wallet["address"] != derived["address"]:
        raise CryptoError("WALLET_ADDRESS_MISMATCH", "Stored address does not match privkey")
    if wallet.get("pubkey") and wallet["pubkey"] != derived["pubkey"]:
        raise CryptoError("WALLET_PUBKEY_MISMATCH", "Stored pubkey does not match privkey")
    return derived


def _ed25519_sign_b58(privkey_b58: str, payload: bytes) -> str:
    seed = b58decode(privkey_b58.strip(), expected_len=32)
    priv_obj = Ed25519PrivateKey.from_private_bytes(seed)
    sig = priv_obj.sign(payload)
    return b58encode(sig)


def ed25519_verify_b58(address: str, payload: bytes, sig_b58: str) -> bool:
    try:
        pub_bytes = pubkey_bytes_from_address(address)
        sig_bytes = b58decode(sig_b58.strip(), expected_len=64)
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, payload)
        return True
    except Exception:
        return False


def sign_escrow_command(
    privkey_b58: str,
    *,
    registry_id: str,
    action: str,
    params: Dict[str, Any],
    expires: int,
    idempotency_key: Optional[str] = None,
    chain_id: str = CHAIN_ID,
) -> Dict[str, Any]:
    """Build and sign a poadomains.link `poa-domains.escrow.v1` envelope."""
    wallet = wallet_from_privkey_b58(privkey_b58)
    key_str = idempotency_key or f"k_{secrets.token_hex(12)}"
    if not re.match(r"^[a-zA-Z0-9_-]{1,64}$", key_str):
        raise CryptoError("BAD_IDEMPOTENCY_KEY", "key must match ^[a-zA-Z0-9_-]{1,64}$")
    command = {
        "domain": ESCROW_DOMAIN,
        "chainId": chain_id,
        "registryId": registry_id,
        "actor": wallet["address"],
        "key": key_str,
        "expires": int(expires),
        "action": action,
        "params": params,
    }
    preimage = canonical_json(command).encode("utf-8")
    signature = _ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, signature):
        raise CryptoError("SELF_VERIFY_FAILED", "Escrow signature self-verification failed")
    return {"command": command, "signature": signature}


def sign_exact_escrow_command(privkey_b58: str, command: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sign a caller-supplied `poa-domains.escrow.v1` command verbatim as canonical sorted-key
    UTF-8 JSON (e.g. copied from the poadomains.link web UI handoff box) without mutating fields.
    Fails closed if required keys are missing, domain mismatches, or actor != derived wallet address.
    """
    if not isinstance(command, dict):
        raise CryptoError("ESCROW_COMMAND_SCHEMA", "command must be a JSON object")
    required = ("domain", "chainId", "registryId", "actor", "key", "expires", "action", "params")
    missing = [k for k in required if k not in command]
    extra = [k for k in command.keys() if k not in required]
    if missing or extra:
        raise CryptoError("ESCROW_COMMAND_SCHEMA", f"command keys mismatch: missing={missing}, extra={extra}")
    if command.get("domain") != ESCROW_DOMAIN:
        raise CryptoError("ESCROW_DOMAIN", f"Expected domain {ESCROW_DOMAIN!r}, got {command.get('domain')!r}")
    wallet = wallet_from_privkey_b58(privkey_b58)
    if command.get("actor") != wallet["address"]:
        raise CryptoError(
            "ESCROW_ACTOR_MISMATCH",
            f"command.actor ({command.get('actor')}) does not match selected wallet ({wallet['address']})",
        )
    preimage = canonical_json(command).encode("utf-8")
    signature = _ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, signature):
        raise CryptoError("SELF_VERIFY_FAILED", "Escrow signature self-verification failed")
    return {"command": command, "signature": signature}


def sign_registry_intent(
    privkey_b58: str,
    *,
    capabilities: Dict[str, Any],
    action: str,
    params: Dict[str, Any],
    nonce: int,
    not_before: int,
    deadline: int,
    max_total: str = "0",
    max_network_fee: str = "0",
    request_id: Optional[str] = None,
    co_signers: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], str]:
    """
    Build and sign a poadomains.link `poa-domains.local.intent.v1` packet.
    Returns `(packet, intent_id)`.
    """
    wallet = wallet_from_privkey_b58(privkey_b58)
    req_id = request_id or f"req_{secrets.token_hex(12)}"
    if not re.match(r"^[a-zA-Z0-9_-]{1,64}$", req_id):
        raise CryptoError("BAD_REQUEST_ID", "requestId must match ^[a-zA-Z0-9_-]{1,64}$")
    cos = sorted(set(co_signers or []))
    body = {
        "domain": capabilities.get("domain", REGISTRY_DOMAIN),
        "revision": capabilities["revision"],
        "chainId": capabilities["chainId"],
        "genesisHash": capabilities["genesisHash"],
        "registryId": capabilities["registryId"],
        "policyHash": capabilities["policyHash"],
        "normalizationHash": capabilities["normalizationHash"],
        "signer": wallet["address"],
        "coSigners": cos,
        "requestId": req_id,
        "nonce": int(nonce),
        "notBefore": int(not_before),
        "deadline": int(deadline),
        "maxTotal": str(max_total),
        "maxNetworkFee": str(max_network_fee),
        "action": action,
        "params": params,
    }
    preimage = canonical_json([REGISTRY_DOMAIN, body]).encode("utf-8")
    sig_b58 = _ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, sig_b58):
        raise CryptoError("SELF_VERIFY_FAILED", "Registry intent self-verification failed")
    intent_id = sha256_hex(canonical_json([INTENT_ID_DOMAIN, body]).encode("utf-8"))
    packet = {"body": body, "signatures": {wallet["address"]: sig_b58}}
    return packet, intent_id


def sign_terms_agreement(
    privkey_b58: str,
    *,
    terms_version: str,
    terms_hash: str,
    agreed_at: int,
    chain_id: str = CHAIN_ID,
) -> Dict[str, Any]:
    """Sign a `poa-domains.terms.v1` statement."""
    wallet = wallet_from_privkey_b58(privkey_b58)
    statement = {
        "domain": TERMS_DOMAIN,
        "chainId": chain_id,
        "actor": wallet["address"],
        "termsVersion": terms_version,
        "termsHash": terms_hash,
        "agreed": True,
        "agreedAt": int(agreed_at),
    }
    preimage = canonical_json(statement).encode("utf-8")
    sig_b58 = _ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, sig_b58):
        raise CryptoError("SELF_VERIFY_FAILED", "Terms signature self-verification failed")
    return {"statement": statement, "signature": sig_b58}


def sign_native_transfer(
    privkey_b58: str,
    *,
    to_address: str,
    amount_poa: str,
    nonce: int,
    ts: int,
    parents: List[str],
    memo: str = "",
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """
    Build and sign a native PoA mainnet transfer matching minepoa.com/client/poa.mjs
    and poadomains.link escrow-codec.ts. Returns `(signed_body, txid)`.
    """
    wallet = wallet_from_privkey_b58(privkey_b58)
    validate_poa_address(to_address)
    amt_micros = parse_poa_to_micros(amount_poa, allow_zero=False)
    amt_norm = format_micros_to_poa(amt_micros)
    if not isinstance(nonce, int) or nonce < 1:
        raise CryptoError("BAD_NONCE", "Native transfer nonce must be >= 1")
    if not isinstance(ts, int) or ts < 1:
        raise CryptoError("BAD_TS", "Timestamp must be positive unix seconds")
    if not isinstance(parents, list) or len(parents) == 0 or len(parents) > 2:
        raise CryptoError("BAD_PARENTS", "Native transfer requires 1..2 parent txids")
    if len(set(parents)) != len(parents):
        raise CryptoError("BAD_PARENTS", "Duplicate parent txid")
    for p in parents:
        if not isinstance(p, str) or not re.match(r"^[0-9a-f]{64}$", p):
            raise CryptoError("BAD_PARENTS", f"Invalid parent txid: {p!r}")
    if len(memo) > 160 or _CTRL_OR_SURROGATE_RE.search(memo):
        raise CryptoError("BAD_MEMO", "Memo must be <= 160 printable chars")

    unsigned = {
        "type": "transfer",
        "cid": chain_id,
        "from": wallet["address"],
        "to": to_address,
        "amount": amt_norm,
        "memo": memo,
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    preimage = canonical_json(unsigned).encode("utf-8")
    txid = sha256_hex(preimage)
    sig_b58 = _ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, sig_b58):
        raise CryptoError("SELF_VERIFY_FAILED", "Native transfer self-verification failed")
    signed = dict(unsigned)
    signed["sig"] = sig_b58
    return signed, txid


def sign_ownership_proof(
    privkey_b58: str,
    *,
    message: str,
    issued_at: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Domain-separated ownership proof signer.
    NEVER blind-signs raw transfer/escrow/registry preimages.
    """
    if not isinstance(message, str) or not message.strip() or len(message) > 1000:
        raise CryptoError("BAD_MESSAGE", "Proof message must be 1..1000 chars")
    lower = message.lower()
    for forbidden in ("poa-domains.escrow", "poa-domains.local.intent", '"type":"transfer"'):
        if forbidden in lower:
            raise CryptoError(
                "BLIND_SIGN_REFUSED",
                f"Refused to sign message containing protocol payload marker {forbidden!r}",
            )
    wallet = wallet_from_privkey_b58(privkey_b58)
    payload_obj = {
        "domain": PROOF_DOMAIN,
        "chainId": CHAIN_ID,
        "address": wallet["address"],
        "message": message,
        "issuedAt": int(issued_at if issued_at is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()),
        "nonce": nonce or secrets.token_hex(8),
    }
    preimage = canonical_json(payload_obj).encode("utf-8")
    sig_b58 = _ed25519_sign_b58(privkey_b58, preimage)
    return {"proof": payload_obj, "signature": sig_b58}


def verify_ownership_proof(envelope: Dict[str, Any]) -> bool:
    if not isinstance(envelope, dict):
        return False
    proof = envelope.get("proof")
    sig = envelope.get("signature")
    if not isinstance(proof, dict) or not isinstance(sig, str):
        return False
    if proof.get("domain") != PROOF_DOMAIN:
        return False
    addr = proof.get("address")
    if not isinstance(addr, str):
        return False
    try:
        preimage = canonical_json(proof).encode("utf-8")
    except CryptoError:
        return False
    return ed25519_verify_b58(addr, preimage, sig)


def redact_secrets(text: str) -> str:
    """Scrub pk_*, poalnk_*, poases_*, VENICE_*, Telegram bot tokens, and privkey JSON fields from output."""
    if not text:
        return text
    s = re.sub(r"\bpk_[A-Za-z0-9_-]{12,}\b", "pk_<REDACTED>", text)
    s = re.sub(r"\bpoalnk_[A-Za-z0-9_-]{12,}\b", "poalnk_<REDACTED>", s)
    s = re.sub(r"\bpoases_[A-Za-z0-9_-]{12,}\b", "poases_<REDACTED>", s)
    s = re.sub(r"\bVENICE_[A-Z_]*[A-Za-z0-9_-]{12,}\b", "VENICE_<REDACTED>", s)
    s = re.sub(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b", "<REDACTED_TG_TOKEN>", s)
    s = re.sub(r'("privkey"\s*:\s*")[^"]+(")', r'\1<REDACTED>\2', s)
    return s
