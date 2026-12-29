#!/usr/bin/env python3
"""Unit tests for HMAC confirm tokens (poa_confirm.py) & 0600 wallet vault (poa_keys.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))
from poa_confirm import cancel_all, canonical_binding, mint_token, verify_and_consume
from poa_crypto import generate_poa_wallet
from poa_keys import load_wallet, resolve_address_or_alias, save_wallet


class TestConfirmAndVault(unittest.TestCase):
    def test_confirm_token_one_shot_and_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            b1 = canonical_binding(
                op="buy_new_domain",
                wallet_alias="trading",
                actor="poa1abc",
                target="hello",
                amount_micros=100_000_000,
                params={"name": "hello"},
            )
            minted = mint_token(b1, ttl_s=120, state_dir=sd, now=1000)
            tok = minted["confirm_token"]
            self.assertTrue(tok.startswith("pdt1_"))

            # Wrong amount must fail MISMATCH and NOT consume
            b_wrong = canonical_binding(
                op="buy_new_domain",
                wallet_alias="trading",
                actor="poa1abc",
                target="hello",
                amount_micros=1000_000_000,
                params={"name": "hello"},
            )
            ok, code, _ = verify_and_consume(tok, b_wrong, state_dir=sd, now=1010)
            self.assertFalse(ok)
            self.assertEqual(code, "CONFIRM_MISMATCH")

            # Exact binding succeeds once
            ok2, code2, _ = verify_and_consume(tok, b1, state_dir=sd, now=1010)
            self.assertTrue(ok2)
            self.assertEqual(code2, "OK")

            # Replay fails (one-shot)
            ok3, code3, _ = verify_and_consume(tok, b1, state_dir=sd, now=1015)
            self.assertFalse(ok3)
            self.assertEqual(code3, "CONFIRM_UNKNOWN")

    def test_confirm_token_expiry_and_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            b = canonical_binding(op="native_transfer", wallet_alias="a", actor="poa1a", target="poa1b", amount_micros=1)
            m = mint_token(b, ttl_s=10, state_dir=sd, now=1000, allow_short_ttl=True)
            ok, code, _ = verify_and_consume(m["confirm_token"], b, state_dir=sd, now=1020)
            self.assertFalse(ok)
            self.assertEqual(code, "CONFIRM_EXPIRED")

            m2 = mint_token(b, ttl_s=120, state_dir=sd, now=2000)
            self.assertEqual(cancel_all(state_dir=sd), 1)
            ok2, _, _ = verify_and_consume(m2["confirm_token"], b, state_dir=sd, now=2005)
            self.assertFalse(ok2)

    def test_wallet_vault_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            w = generate_poa_wallet()
            meta = save_wallet("trading", w, tag="main", make_default=True, state_dir=sd)
            self.assertEqual(meta["alias"], "trading")
            self.assertEqual(meta["address"], w["address"])
            self.assertTrue(meta["is_default"])

            alias, loaded = load_wallet(None, state_dir=sd)
            self.assertEqual(alias, "trading")
            self.assertEqual(loaded["privkey"], w["privkey"])

            addr, label = resolve_address_or_alias("trading", state_dir=sd)
            self.assertEqual(addr, w["address"])
            self.assertIn("trading", label)

            with self.assertRaises(FileExistsError):
                save_wallet("trading", w, state_dir=sd)


if __name__ == "__main__":
    unittest.main()
