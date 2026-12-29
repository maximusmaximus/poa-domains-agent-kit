#!/usr/bin/env python3
"""Unit tests for poa_crypto.py — poa-keygen v1 parity & poadomains.link/minepoa wire codecs."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))
from poa_crypto import (
    CHAIN_ID,
    ESCROW_DOMAIN,
    INTENT_ID_DOMAIN,
    REGISTRY_DOMAIN,
    TERMS_DOMAIN,
    CryptoError,
    b58decode,
    b58encode,
    canonical_json,
    ed25519_verify_b58,
    format_micros_to_poa,
    generate_poa_wallet,
    keypair_from_seed,
    parse_poa_to_micros,
    redact_secrets,
    sha256_hex,
    sign_escrow_command,
    sign_native_transfer,
    sign_ownership_proof,
    sign_registry_intent,
    sign_terms_agreement,
    validate_poa_address,
    verify_ownership_proof,
    verify_wallet_dict,
    wallet_from_privkey_b58,
)


class TestPoaCrypto(unittest.TestCase):
    def test_base58_roundtrip_leading_zeros(self):
        raw = b"\x00\x00\x01\x02\xff" * 6 + b"\x00\xab"
        self.assertEqual(len(raw), 32)
        enc = b58encode(raw)
        self.assertTrue(enc.startswith("11"))
        self.assertEqual(b58decode(enc, expected_len=32), raw)

    def test_poa_keygen_v1_schema_and_determinism(self):
        # Known RFC 8032 Ed25519 Test Vector 1 seed
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        w = keypair_from_seed(seed, created="2026-11-28T00:00:00.000Z")
        self.assertEqual(w["version"], 1)
        self.assertEqual(w["pubkey"], b58encode(expected_pub))
        self.assertEqual(w["address"], "poa1" + b58encode(expected_pub))
        self.assertEqual(w["privkey"], b58encode(seed))
        self.assertIsNone(w["invited_by"])
        # Re-derivation from Base58 privkey matches identically
        w2 = wallet_from_privkey_b58(w["privkey"], created=w["created"])
        self.assertEqual(w, w2)
        verify_wallet_dict(w)

    def test_generate_offline_wallet_valid(self):
        w = generate_poa_wallet()
        self.assertTrue(w["address"].startswith("poa1"))
        self.assertEqual(validate_poa_address(w["address"]), w["address"])
        verify_wallet_dict(w)

    def test_canonical_json_rejects_floats_and_unsafe_keys(self):
        self.assertEqual(canonical_json({"b": 1, "a": "x"}), '{"a":"x","b":1}')
        with self.assertRaises(CryptoError):
            canonical_json({"price": 100.5})
        with self.assertRaises(CryptoError):
            canonical_json({"__proto__": "bad"})

    def test_canonical_json_multiline_lf_values_strict_keys_and_memos(self):
        bio = (
            '<Card title="The case for loving the machine">\n'
            "> \"Machines take me by surprise with great frequency.\" — Alan Turing 🤖\n"
            "</Card>\n"
            "<Divider />\n"
            "Closing line."
        )
        encoded = canonical_json({"description": bio})
        self.assertEqual(encoded, '{"description":' + json.dumps(bio, ensure_ascii=False) + "}")
        self.assertIn("\\n", encoded)
        self.assertNotIn("\n", encoded)

        # Reject CR, tab, NUL, and lone surrogate inside string values
        for bad_val in ("line1\r\nline2", "line1\rline2", "col1\tcol2", "bad\x00nul", "lone\ud800surrogate"):
            with self.assertRaises(CryptoError, msg=f"expected rejection for {bad_val!r}"):
                canonical_json({"description": bad_val})

        # Object keys must remain strict (LF forbidden in keys)
        with self.assertRaises(CryptoError):
            canonical_json({"bad\nkey": "ok"})

        # Native transfer memos must remain strict (LF forbidden in memos)
        w = generate_poa_wallet()
        dest = generate_poa_wallet()
        with self.assertRaises(CryptoError):
            sign_native_transfer(
                w["privkey"],
                to_address=dest["address"],
                amount_poa="10",
                nonce=1,
                ts=1_795_933_100,
                parents=["aa" * 32],
                memo="line1\nline2",
            )

    def test_micros_exact_arithmetic(self):
        self.assertEqual(parse_poa_to_micros("100"), 100_000_000)
        self.assertEqual(parse_poa_to_micros("100.000001"), 100_000_001)
        self.assertEqual(format_micros_to_poa(1_000_000_000), "1000.000000")
        with self.assertRaises(CryptoError):
            parse_poa_to_micros("0.000000", allow_zero=False)
        self.assertEqual(parse_poa_to_micros("0.000000", allow_zero=True), 0)

    def test_escrow_command_signing(self):
        w = generate_poa_wallet()
        env = sign_escrow_command(
            w["privkey"],
            registry_id="4c27c2d05c20f03e3ca1dfe90bb2cea4eb24c57b72a6a5d4074dbf15b6bbbed3",
            action="intent",
            params={"amount": "100.000000"},
            expires=2_000_000_000,
            idempotency_key="test_k_1",
        )
        self.assertEqual(env["command"]["domain"], ESCROW_DOMAIN)
        self.assertEqual(env["command"]["actor"], w["address"])
        preimage = canonical_json(env["command"]).encode("utf-8")
        self.assertTrue(ed25519_verify_b58(w["address"], preimage, env["signature"]))

    def test_registry_intent_signing(self):
        w = generate_poa_wallet()
        caps = {
            "domain": REGISTRY_DOMAIN,
            "revision": "poa-mainnet-v1",
            "chainId": CHAIN_ID,
            "genesisHash": "2e" * 32,
            "registryId": "4c" * 32,
            "policyHash": "de" * 32,
            "normalizationHash": "8f" * 32,
        }
        pkt, intent_id = sign_registry_intent(
            w["privkey"],
            capabilities=caps,
            action="setPrimaryName",
            params={"name": "test", "expectedDeedId": "deed_1", "expectedVersion": 1},
            nonce=0,
            not_before=1_795_900_000,
            deadline=1_795_901_800,
        )
        self.assertEqual(len(intent_id), 64)
        self.assertEqual(INTENT_ID_DOMAIN, "local-intent-id/v1")
        self.assertEqual(
            intent_id,
            sha256_hex(canonical_json([INTENT_ID_DOMAIN, pkt["body"]]).encode("utf-8")),
        )
        sig = pkt["signatures"][w["address"]]
        preimage = canonical_json([REGISTRY_DOMAIN, pkt["body"]]).encode("utf-8")
        self.assertTrue(ed25519_verify_b58(w["address"], preimage, sig))

        # Multi-line setMetadata intent signs & computes matching local-intent-id/v1 hash
        md_pkt, md_intent_id = sign_registry_intent(
            w["privkey"],
            capabilities=caps,
            action="setMetadata",
            params={
                "name": "test",
                "expectedDeedId": "deed_1",
                "expectedVersion": 2,
                "metadata": {
                    "cid": "11" * 32,
                    "document": {"schema": "poa-profile-v1", "description": "Line 1\n\n> Quote\nLine 4"},
                },
            },
            nonce=1,
            not_before=1_795_900_000,
            deadline=1_795_901_800,
        )
        self.assertEqual(
            md_intent_id,
            sha256_hex(canonical_json(["local-intent-id/v1", md_pkt["body"]]).encode("utf-8")),
        )
        md_preimage = canonical_json([REGISTRY_DOMAIN, md_pkt["body"]]).encode("utf-8")
        self.assertTrue(ed25519_verify_b58(w["address"], md_preimage, md_pkt["signatures"][w["address"]]))

    def test_terms_and_native_transfer_signing(self):
        w = generate_poa_wallet()
        dest = generate_poa_wallet()
        t_env = sign_terms_agreement(
            w["privkey"], terms_version="2026-11-24.v1", terms_hash="a0" * 32, agreed_at=1_795_933_000
        )
        self.assertEqual(t_env["statement"]["domain"], TERMS_DOMAIN)
        self.assertTrue(
            ed25519_verify_b58(w["address"], canonical_json(t_env["statement"]).encode("utf-8"), t_env["signature"])
        )

        signed_tx, txid = sign_native_transfer(
            w["privkey"],
            to_address=dest["address"],
            amount_poa="100",
            nonce=1,
            ts=1_795_933_100,
            parents=["aa" * 32, "bb" * 32],
            memo="poadomains:intent_123",
        )
        self.assertEqual(signed_tx["amount"], "100.000000")
        self.assertEqual(len(txid), 64)
        unsigned = {k: v for k, v in signed_tx.items() if k != "sig"}
        self.assertTrue(ed25519_verify_b58(w["address"], canonical_json(unsigned).encode("utf-8"), signed_tx["sig"]))

    def test_ownership_proof_refuses_protocol_blind_signing(self):
        w = generate_poa_wallet()
        proof = sign_ownership_proof(w["privkey"], message="Hello PoA Domains")
        self.assertTrue(verify_ownership_proof(proof))
        with self.assertRaises(CryptoError):
            sign_ownership_proof(w["privkey"], message='{"domain":"poa-domains.escrow.v1"}')

    def test_secret_redaction(self):
        fake_bot = "1234567890" + ":" + "AA" + ("x" * 33)
        fake_ven = "VENICE_INFERENCE_KEY_" + "abcdefghijklmnop"
        fake_pk = "pk_" + "secret1234567890"
        fake_priv = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
        s = f'key={fake_pk} venice={fake_ven} bot={fake_bot} "privkey":"{fake_priv}"'
        red = redact_secrets(s)
        self.assertNotIn("secret1234567890", red)
        self.assertNotIn("abcdefghijklmnop", red)
        self.assertNotIn("AAxxxxx", red)
        self.assertNotIn("5HueCGU8rMjx", red)


if __name__ == "__main__":
    unittest.main()
