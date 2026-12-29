#!/usr/bin/env python3
"""Unit tests for Cart Handoff v2 validation, uncensored model allowlist, planner cap guard & Telegram UX."""

import argparse
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))
import poa_batch
import poa_crypto
import poa_domains_cli
import poa_http
import poa_notify
import poa_watchdog
from poa_domains_cli import _classify_escrow_response, validate_cart_v2, validate_escrow_params
from poa_notify import KITCHEN_SINK_KEYBOARD, PRESETS, chunk_text, notify_process_progress, unescape_text
from poa_plan_builder import assert_uncensored_model, validate_plan_caps


class TestDomainsCartAndPlanner(unittest.TestCase):
    def setUp(self):
        self.live_caps = {
            "chainId": "poa-mainnet-1",
            "revision": "poa-mainnet-v1",
            "genesisHash": "2e" * 32,
            "registryId": "4c" * 32,
            "policyHash": "de" * 32,
            "normalizationHash": "8f" * 32,
        }

    def test_cart_v2_valid_and_rejects_tampering(self):
        good = {
            "schema": "poa-domains.agent-cart.v2",
            "registry": dict(self.live_caps),
            "items": [
                {"name": "alpha", "action": "issue", "asset": "POA", "maxTotal": "100000000"},
                {"name": "🚀", "action": "issue", "asset": "POA", "maxTotal": "1000000000"},
            ],
            "spendingCapByAsset": {"POA": "1100000000"},
        }
        res = validate_cart_v2(good, self.live_caps)
        self.assertTrue(res["valid"], res)
        self.assertEqual(res["total_poa"], "1100.000000")

        # Tampered registryId fails
        bad_id = dict(good, registry={**self.live_caps, "registryId": "00" * 32})
        self.assertFalse(validate_cart_v2(bad_id, self.live_caps)["valid"])

        # Synthetic demo cart fails
        bad_demo = dict(good, demo=True)
        self.assertFalse(validate_cart_v2(bad_demo, self.live_caps)["valid"])

        # Cap sum mismatch fails
        bad_cap = dict(good, spendingCapByAsset={"POA": "100000000"})
        self.assertFalse(validate_cart_v2(bad_cap, self.live_caps)["valid"])

    def test_uncensored_model_allowlist_blocks_censored(self):
        self.assertEqual(
            assert_uncensored_model("abliteration-abliterated-model-large-v2"),
            "abliteration-abliterated-model-large-v2",
        )
        self.assertEqual(
            assert_uncensored_model("deepseek-v4-1-flash-1017-uncensored"),
            "deepseek-v4-1-flash-1017-uncensored",
        )
        for forbidden in ("claude-opus-5", "openai-gpt-55", "gemini-4-neon", "qwen-3-7-max", "zai-org-glm-5-1"):
            with self.assertRaises(ValueError):
                assert_uncensored_model(forbidden)

    def test_planner_cap_guard(self):
        raw_plan = {
            "title": "Buy 2 names",
            "summary": "Buy alpha and beta",
            "steps": [
                {"kind": "buy_new", "target": "alpha", "estimated_poa": "100.000000"},
                {"kind": "buy_new", "target": "beta", "estimated_poa": "100.000000"},
            ],
        }
        v = validate_plan_caps(raw_plan, max_poa_micros=250_000_000)
        self.assertEqual(v["total_poa"], "200.000000")
        with self.assertRaises(ValueError):
            validate_plan_caps(raw_plan, max_poa_micros=150_000_000)

    def test_telegram_kitchen_sink_and_hygiene(self):
        self.assertGreaterEqual(len(KITCHEN_SINK_KEYBOARD), 4)
        for required in ("kitchen-sink", "confirm-spend", "confirm-key", "confirm-plan", "keys", "domains", "retry"):
            self.assertIn(required, PRESETS)
        self.assertEqual(unescape_text("Line 1\\nLine 2"), "Line 1\nLine 2")
        chunks = chunk_text("A" * 8000, limit=3800)
        self.assertEqual(len(chunks), 3)
        self.assertTrue(all(len(c) <= 3800 for c in chunks))
        # Bare `post` without --text must NEVER send an orphan "What next?" Telegram message
        res_post = poa_notify.send_preset("post")
        self.assertTrue(res_post.get("ok"))
        self.assertTrue(res_post.get("skipped"))

    def test_escrow_param_schema_precheck(self):
        good = validate_escrow_params("bid", {"auction": "a" * 64, "amount": "110.000001"})
        self.assertEqual(good, {"auction": "a" * 64, "amount": "110.000001"})
        norm = validate_escrow_params("bid", {"auction": "a" * 64, "amount": "125"})
        self.assertEqual(norm["amount"], "125.000000")
        with self.assertRaises(ValueError) as ctx:
            validate_escrow_params("bid", {"auctionId": "a" * 64, "expectedVersion": 0, "asset": "POA", "amount": "110000001", "beneficiary": "poa1x"})
        self.assertIn("ESCROW_SCHEMA_PRECHECK", str(ctx.exception))
        self.assertIn('"auction"', str(ctx.exception))

        # PR #211: 100 POA floor enforced on list, open, list-sub
        self.assertEqual(validate_escrow_params("list", {"name": "fuck.ai", "price": "800"})["price"], "800.000000")
        self.assertEqual(validate_escrow_params("open", {"name": "alpha", "reserve": "100"})["reserve"], "100.000000")
        self.assertEqual(validate_escrow_params("list-sub", {"parent": "ai", "price": "100"})["price"], "100.000000")
        for action, payload in (
            ("list", {"name": "alpha", "price": "99.999999"}),
            ("open", {"name": "alpha", "reserve": "50"}),
            ("list-sub", {"parent": "ai", "price": "25"}),
        ):
            with self.assertRaises(ValueError) as c2:
                validate_escrow_params(action, payload)
            self.assertIn("ESCROW_RESERVE", str(c2.exception))

        # PR #231: list-sub rejects subdomains (use list instead); cancel-sub strictly requires listing
        with self.assertRaises(ValueError) as c3:
            validate_escrow_params("list-sub", {"parent": "fuck.ai", "price": "100"})
        self.assertIn("ESCROW_TITLE", str(c3.exception))
        self.assertEqual(validate_escrow_params("cancel-sub", {"listing": "b" * 64}), {"listing": "b" * 64})
        with self.assertRaises(ValueError):
            validate_escrow_params("cancel-sub", {"parent": "ai"})

    def test_escrow_preflight_registry_code_classification(self):
        st, code, reg, msg = _classify_escrow_response(
            409,
            {
                "code": "ESCROW_SUB_NOT_READY",
                "registryCode": "METADATA_BINDING",
                "accepted": False,
                "message": "Subname registration failed metadata binding.",
            },
        )
        self.assertEqual((st, code, reg), ("REJECTED", "ESCROW_SUB_NOT_READY", "METADATA_BINDING"))
        self.assertIn("metadata", msg.lower())

        st2, code2, reg2, _ = _classify_escrow_response(
            503,
            {"code": "ESCROW_UNAVAILABLE", "accepted": "unknown"},
        )
        self.assertEqual((st2, code2, reg2), ("UNKNOWN", "ESCROW_UNAVAILABLE", None))

    def test_sign_exact_escrow_command(self):
        w = poa_crypto.generate_poa_wallet()
        cmd = {
            "domain": "poa-domains.escrow.v1",
            "chainId": "poa-mainnet-1",
            "registryId": "4c" * 32,
            "actor": w["address"],
            "key": "exactkey123",
            "expires": 1999999999,
            "action": "list",
            "params": {"name": "fuck.ai", "price": "800.000000"},
        }
        env = poa_crypto.sign_exact_escrow_command(w["privkey"], cmd)
        self.assertEqual(env["command"], cmd)
        preimage = poa_crypto.canonical_json(cmd).encode("utf-8")
        self.assertTrue(poa_crypto.ed25519_verify_b58(w["address"], preimage, env["signature"]))
        # Wrong actor fails closed
        bad_cmd = dict(cmd, actor=poa_crypto.generate_poa_wallet()["address"])
        with self.assertRaises(poa_crypto.CryptoError):
            poa_crypto.sign_exact_escrow_command(w["privkey"], bad_cmd)

    def test_eta_formatters_and_terse_progress(self):
        self.assertEqual(poa_http.format_eta(3), "finishing")
        self.assertEqual(poa_http.format_eta(42), "~42s left")
        self.assertEqual(poa_http.format_eta(360), "~6m left")
        self.assertEqual(poa_http.format_eta(4500), "~1h 15m left")
        self.assertEqual(poa_http.format_duration_short(125), "2m")
        eta = poa_batch.estimate_eta_seconds(started_at=1000.0, completed_this_run=10, remaining_items=30, now=1100.0)
        self.assertAlmostEqual(eta, 300.0, delta=0.1)

        sent_texts = []
        with mock.patch.object(poa_notify, "send_telegram", side_effect=lambda txt, **kw: sent_texts.append(txt) or {"ok": True}):
            notify_process_progress("Batch Buy", done=12, total=40, eta="~6m left")
        self.assertEqual(sent_texts, ["⏳ Batch Buy: 12/40 · ~6m left"])

    def test_watchdog_fixed_keys_no_spam(self):
        # Watchdog MUST NEVER send unsolicited platform/status chat messages (banner-only!)
        self.assertFalse(hasattr(poa_watchdog, "send_telegram"))
        with tempfile.TemporaryDirectory() as td:
            st = {"alerts": {}, "last_unknown_count": 5}
            with mock.patch.object(poa_watchdog, "get_state_dir", return_value=Path(td)), \
                 mock.patch.object(poa_watchdog, "load_watch_queue", return_value={"items": {}}):
                jdir = Path(td) / "journal" / "domains"
                jdir.mkdir(parents=True, exist_ok=True)
                for i in range(3):
                    (jdir / f"u{i}.json").write_text(
                        f'{{"entry_id":"u{i}","action":"bid","status":"UNKNOWN","created_at":9999999999}}',
                        encoding="utf-8",
                    )
                res = poa_watchdog.check_unknown_journal(st)
                self.assertEqual(res["recent_unwatched_spend_unknowns"], 3)

            with mock.patch.object(
                poa_watchdog,
                "inspect_checkpoint_health",
                return_value={"verdict": "LAGGING_PAST_NOMINAL", "checkpoint_height": 2080000, "checkpoint_age_min": 40.0},
            ):
                cp = poa_watchdog.check_checkpoint_lag({"alerts": {}})
                self.assertEqual(cp["checkpoint_age_min"], 40.0)

    def test_intent_result_extraction_and_nonce_resolution(self):
        # Live POST /v1/escrow/intent nests fields inside `result`
        resp = {
            "action": "intent",
            "result": {
                "intent": "de3b275b" * 8,
                "memo": "poadomains:" + ("de3b275b" * 8),
                "to": "poa1EscrowAddr1111111111111111111111111111111",
            },
        }
        iid, to_addr = poa_domains_cli.extract_intent_details(resp)
        self.assertEqual(iid, "de3b275b" * 8)
        self.assertEqual(to_addr, "poa1EscrowAddr1111111111111111111111111111111")

        # Live MCP `get_nonce` returns `{"nonce": 2}` (NOT `nextNonce`)
        with mock.patch.object(poa_domains_cli, "mcp_call", return_value={"ok": True, "data": {"nonce": 2}}):
            self.assertEqual(poa_domains_cli.fetch_registry_nonce("poa1Test"), 2)
        with mock.patch.object(poa_domains_cli, "mcp_call", return_value={"ok": False}), \
             mock.patch.object(poa_domains_cli, "rest_request", return_value=(200, {"nonce": 7})):
            self.assertEqual(poa_domains_cli.fetch_registry_nonce("poa1Test"), 7)

    def test_batch_pre_deposit_guards_prevent_duplicate_and_reserved_deposits(self):
        w = poa_crypto.generate_poa_wallet()
        ec = {"address": "poa1Escrow11111111111111111111111111111111111", "registryId": "4c" * 32}

        # 1) Reserved name must fail BEFORE any escrow intent or transfer
        rec1 = {}
        with mock.patch.object(poa_batch, "load_wallet", return_value=("TG1-01", w)), \
             mock.patch.object(poa_batch, "mcp_call", side_effect=[
                 {"ok": True, "data": {"deed": None}},
                 {"ok": True, "data": {"available": False, "blockedBy": "RESERVED_NAME"}},
             ]), \
             mock.patch.object(poa_batch, "_submit_escrow_inproc") as m_sub:
            poa_batch._phase_intent_and_deposit({"name": "vault", "wallet": "TG1-01", "price_poa": "100.000000"}, rec1, ec)
            self.assertIn("RESERVED_NAME", rec1.get("failed", ""))
            m_sub.assert_not_called()

        # 2) Existing escrow credit >= price must skip deposit & intent completely
        rec2 = {}
        with mock.patch.object(poa_batch, "load_wallet", return_value=("TG1-03", w)), \
             mock.patch.object(poa_batch, "mcp_call", side_effect=[
                 {"ok": True, "data": {"deed": None}},
                 {"ok": True, "data": {"available": True}},
             ]), \
             mock.patch.object(poa_batch, "fetch_escrow_available_micros", return_value=100_000_000), \
             mock.patch.object(poa_batch, "_submit_escrow_inproc") as m_sub2:
            poa_batch._phase_intent_and_deposit({"name": "beacon", "wallet": "TG1-03", "price_poa": "100.000000"}, rec2, ec)
            self.assertTrue(rec2.get("detected"))
            self.assertTrue(rec2.get("reused_escrow_credit"))
            m_sub2.assert_not_called()

    def test_clean_mobile_card_formatters_and_degraded_balance_safety(self):
        # Range compression & wallet grouping
        self.assertEqual(
            poa_http.compress_wallet_aliases([f"TG2-{i:02d}" for i in range(5, 30)]),
            "TG2-05..29",
        )
        self.assertEqual(
            poa_http.compress_wallet_aliases(["TG1-01", "TG1-02", "TG1-08"]),
            "TG1-01, TG1-02, TG1-08",
        )
        self.assertEqual(poa_http.format_poa_compact("1846.825414"), "1,846.83")
        self.assertEqual(poa_http.format_poa_compact("80990.900000"), "80,990.9")

        card = poa_http.format_portfolio_card(
            [
                ("TG1-09", 4_800_000_000),
                ("TG1-02", 4_700_000_000),
                ("TG1-03", 4_700_000_000),
                ("TG1", 900_000),
                ("TG2", 0),
            ],
            [
                ("TG1-05", 1_846_825_414),
                ("TG1-01", 200_000_000),
                ("TG1-02", 200_000_000),
                ("TG1-09", 0),
            ],
            total_native_micros=14_200_900_000,
            total_effective_micros=14_200_900_000,
            total_escrow_avail_micros=2_246_825_414,
            wallet_count=5,
        )
        self.assertIn("Native: 14,200.9 POA", card)
        self.assertIn("Escrow: 2,246.83 POA available", card)
        self.assertIn("TG1-02, TG1-03 (2): 4,700 POA each", card)
        self.assertIn("Dust: TG1 (0.9) · 1 empty", card)
        self.assertNotIn("`", card)
        self.assertNotIn("NODE_DEGRADED", card)

        # Partial read warning appears explicitly if any wallet timed out (never silently zeroed!)
        partial_card = poa_http.format_portfolio_card(
            [("TG1-09", 4_800_000_000)],
            [],
            total_native_micros=4_800_000_000,
            total_effective_micros=4_800_000_000,
            total_escrow_avail_micros=0,
            wallet_count=2,
            unreadable_native=1,
        )
        self.assertIn("Partial read: 1 native", partial_card)

        # Degraded checkpoint (cutoff_ts=None) MUST NOT double-count historical (>1h old) txs
        import poa_tx_guard as guard
        import time as _t
        me = "poa1SenderAddr11111111111111111111111111111111"
        other = "poa1OtherAddr22222222222222222222222222222222"
        old_ts = int(_t.time()) - 7200
        addr_data = {
            "address": me,
            "balance": "4700.000000",
            "balance_as_of": {"checkpoint_height": 2118000},
            "txs": [
                {"id": "1" * 64, "type": "transfer", "from_addr": other, "to_addr": me, "amount": "5000.000000", "ts": old_ts, "atts": 8, "final": 1},
            ],
        }
        stale_journal = [
            {"txid": "9" * 64, "state": "SUBMITTED", "created_at": old_ts - 25000, "body": {"from": me, "amount": "300.000000", "nonce": 1}},
        ]
        with tempfile.TemporaryDirectory() as td:
            res = guard.compute_effective_balance(
                me, addr_data, journal_entries=stale_journal, checkpoint_cutoff_ts=None, state_dir=Path(td)
            )
            self.assertEqual(res["effective_spendable_poa"], "4700.000000")
            self.assertEqual(res["local_unseen_out_poa"], "0.000000")

    def test_batch_escrow_idempotent_retry_on_503_hold_and_timeout(self):
        import poa_batch
        w = poa_crypto.generate_poa_wallet()
        ec = {"registryId": "reg1", "address": "poa1EscrowAddr3333333333333333333333333333333"}
        seen_envs = []

        def fake_sub(wallet, ec_arg, action, params, **kwargs):
            seen_envs.append((kwargs.get("envelope"), kwargs.get("entry_id")))
            n = len(seen_envs)
            if n == 1:
                return 503, {"code": "ESCROW_NODE_HTTP", "accepted": False}, kwargs.get("entry_id")
            if n == 2:
                return 409, {"code": "ESCROW_NETWORK_HELD", "accepted": False, "retryable": True}, kwargs.get("entry_id")
            if n == 3:
                return 0, {"error": "Read timed out"}, kwargs.get("entry_id")
            return 200, {"ok": True, "result": {"intent": {"id": "int_ok_1"}}}, kwargs.get("entry_id")

        with mock.patch.object(poa_batch, "_submit_escrow_inproc", side_effect=fake_sub), \
             mock.patch.object(poa_batch, "_wait_escrow_live", return_value=ec), \
             mock.patch.object(poa_batch.time, "sleep", return_value=None):
            rc, resp, eid, _ = poa_batch._submit_escrow_with_retry(
                w, ec, "intent", {"amount": "110.000000"}, route="/v1/escrow/intent", max_attempts=5
            )
            self.assertEqual(rc, 200)
            self.assertEqual(len(seen_envs), 4)
            # CRITICAL: All retries MUST reuse the EXACT SAME signed envelope & entry_id!
            first_env, first_eid = seen_envs[0]
            for env, eid_i in seen_envs[1:]:
                self.assertEqual(env, first_env)
                self.assertEqual(eid_i, first_eid)

        # Non-retryable error (ESCROW_INSUFFICIENT_FUNDS) MUST fail fast on attempt 1
        calls_nr = []
        def fake_nr(wallet, ec_arg, action, params, **kwargs):
            calls_nr.append(1)
            return 400, {"code": "ESCROW_INSUFFICIENT_FUNDS", "accepted": False}, kwargs.get("entry_id")

        with mock.patch.object(poa_batch, "_submit_escrow_inproc", side_effect=fake_nr), \
             mock.patch.object(poa_batch.time, "sleep", return_value=None):
            rc_nr, _, _, _ = poa_batch._submit_escrow_with_retry(w, ec, "issue", {"name": "test"}, max_attempts=5)
            self.assertEqual(rc_nr, 400)
            self.assertEqual(len(calls_nr), 1)

    def test_batch_bad_nonce_self_heal_and_stale_journal_floor_expiry(self):
        import json
        import poa_batch
        import poa_tx_guard as guard
        w = poa_crypto.generate_poa_wallet()
        to_addr = poa_crypto.generate_poa_wallet()["address"]
        parents = ["a" * 64, "b" * 64]

        # 1) Stale (>15m) BROADCAST_UNKNOWN journal entry MUST NOT poison local_journal_next_nonce
        with tempfile.TemporaryDirectory() as td:
            jdir = Path(td) / "journal" / "native"
            jdir.mkdir(parents=True)
            now_s = 1_800_000_000
            # Stale unconfirmed nonce=3 (2h old) -> ignored
            (jdir / ("1" * 64 + ".json")).write_text(
                json.dumps({"txid": "1" * 64, "state": guard.STATE_BROADCAST_UNKNOWN, "created_at": now_s - 7200, "body": {"from": w["address"], "nonce": 3}}),
                encoding="utf-8",
            )
            # Confirmed nonce=2 -> still respected -> floor=3
            (jdir / ("2" * 64 + ".json")).write_text(
                json.dumps({"txid": "2" * 64, "state": guard.STATE_PEER_FINAL, "created_at": now_s - 7200, "body": {"from": w["address"], "nonce": 2}}),
                encoding="utf-8",
            )
            self.assertEqual(guard.local_journal_next_nonce(w["address"], state_dir=Path(td), now=now_s), 3)
            # Fresh unconfirmed nonce=5 (2m old) -> still respected -> floor=6
            (jdir / ("3" * 64 + ".json")).write_text(
                json.dumps({"txid": "3" * 64, "state": guard.STATE_BROADCAST_UNKNOWN, "created_at": now_s - 120, "body": {"from": w["address"], "nonce": 5}}),
                encoding="utf-8",
            )
            self.assertEqual(guard.local_journal_next_nonce(w["address"], state_dir=Path(td), now=now_s), 6)

        # 2) bad nonce 4 (expected 3) -> safely self-heals ONCE with nonce=3
        broadcasts = []
        def fake_bcast(signed, txid, **kwargs):
            broadcasts.append(signed["nonce"])
            if signed["nonce"] == 4:
                return {"ok": False, "status": "REJECTED", "response": {"error": "bad nonce 4 (expected 3)", "next_nonce": 3}}
            return {"ok": True, "status": "SUBMITTED", "state": "SUBMITTED"}

        with mock.patch.object(poa_batch, "broadcast_native_transfer", side_effect=fake_bcast):
            res, txid, used = poa_batch._broadcast_with_nonce_heal(
                w, "TG1-09", to_address=to_addr, amount_poa="110.000000", memo="poadomains:int1",
                nonce=4, cutoff=100, parents=parents,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(used, 3)
            self.assertEqual(broadcasts, [4, 3])

        # 3) bad nonce 3 (expected 4) when exact memo already landed -> adopts existing txid (ZERO double-send!)
        bcast2 = []
        def fake_bcast2(signed, txid, **kwargs):
            bcast2.append(signed["nonce"])
            return {"ok": False, "status": "REJECTED", "response": {"error": "bad nonce 3 (expected 4)", "next_nonce": 4}}

        with mock.patch.object(poa_batch, "broadcast_native_transfer", side_effect=fake_bcast2), \
             mock.patch.object(poa_batch, "_find_existing_tx_by_memo", return_value="e" * 64):
            res2, txid2, _ = poa_batch._broadcast_with_nonce_heal(
                w, "TG1-09", to_address=to_addr, amount_poa="110.000000", memo="poadomains:int2",
                nonce=3, cutoff=100, parents=parents,
            )
            self.assertTrue(res2["ok"])
            self.assertEqual(txid2, "e" * 64)
            self.assertEqual(bcast2, [3])

    def test_batch_quote_rejects_reserved_unsupported_and_deposits_shortfall_only(self):
        import poa_batch
        w = poa_crypto.generate_poa_wallet()
        ec = {"registryId": "reg1", "address": "poa1EscrowAddr3333333333333333333333333333333"}

        # 1) MCP ok=False with RESERVED_NAME or UNSUPPORTED_NAME MUST block deposit!
        for bad_name, bad_code in [("vault", "RESERVED_NAME"), ("\U0001F525\uFE0F", "UNSUPPORTED_NAME")]:
            rec = {}
            with mock.patch.object(poa_batch, "load_wallet", return_value=("TG2-06", w)), \
                 mock.patch.object(poa_batch, "mcp_call", side_effect=[
                     {"ok": True, "data": {"deed": None}},
                     {"ok": False, "isError": True, "data": {"code": bad_code, "accepted": False}},
                 ]), \
                 mock.patch.object(poa_batch, "_submit_escrow_with_retry") as m_sub:
                poa_batch._phase_intent_and_deposit({"name": bad_name, "wallet": "TG2-06", "price_poa": "1000.000000"}, rec, ec)
                self.assertIn(bad_code, rec.get("failed", ""))
                m_sub.assert_not_called()

        # 2) Partial escrow balance (120 POA out of 1,000 POA needed) deposits ONLY 880 POA shortfall!
        rec_short = {}
        intent_amounts = []
        def fake_retry(wallet, ec_arg, action, params, **kwargs):
            intent_amounts.append(params.get("amount"))
            return 200, {"ok": True, "result": {"intent": {"id": "int_short_1", "address": ec["address"]}}}, "e1", ec_arg

        with mock.patch.object(poa_batch, "load_wallet", return_value=("TG2-05", w)), \
             mock.patch.object(poa_batch, "mcp_call", side_effect=[
                 {"ok": True, "data": {"deed": None}},
                 {"ok": True, "data": {"available": True, "name": "\U0001F3AE", "poaPrice": "1000.000000", "tier": "premium"}},
             ]), \
             mock.patch.object(poa_batch, "fetch_escrow_available_micros", return_value=120_000_000), \
             mock.patch.object(poa_batch, "_submit_escrow_with_retry", side_effect=fake_retry), \
             mock.patch.object(poa_batch, "record_escrow_intent"), \
             mock.patch.object(poa_batch, "fetch_transfer_context", return_value={"next_nonce": 2, "cutoff": 100, "parents": ["a" * 64]}), \
             mock.patch.object(poa_batch, "_broadcast_with_nonce_heal", return_value=({"ok": True, "status": "SUBMITTED"}, "f" * 64, 2)):
            poa_batch._phase_intent_and_deposit({"name": "\U0001F3AE", "wallet": "TG2-05", "price_poa": "1000.000000"}, rec_short, ec)
            self.assertEqual(intent_amounts, ["880.000000"])
            self.assertEqual(rec_short.get("deposit_amount_poa"), "880.000000")
            self.assertEqual(rec_short.get("deposit_txid"), "f" * 64)

    def test_watchdog_no_5m_spam_on_count_growth_and_1000_poa_inline_threshold(self):
        import poa_batch
        import poa_keys
        # 1) 1,000 POA inline approval & probe threshold enforced everywhere
        self.assertEqual(poa_keys.PROBE_THRESHOLD_POA, "1000")
        self.assertEqual(poa_batch.INLINE_APPROVAL_THRESHOLD_MICROS, 1_000_000_000)

        # 2) Queue mode & onboarding tip suppression baked into config.template.yaml
        cfg_txt = (Path(__file__).resolve().parent.parent / "config" / "config.template.yaml").read_text(encoding="utf-8")
        self.assertIn('busy_input_mode: "queue"', cfg_txt)
        self.assertIn('busy_text_mode: "queue"', cfg_txt)
        self.assertIn("busy_input_prompt: true", cfg_txt)

        # 3) Watchdog translates escrow holds / network lag into silent top pinned banner sections
        #    and NEVER sends chat messages for platform status!
        with mock.patch.object(poa_watchdog, "_read_active_batch_job", return_value=None):
            held_sections = poa_watchdog.build_banner_sections({
                "escrow": {"ok": True, "state": "held", "hold_streak": 2},
                "checkpoint": {"verdict": "LAGGING_PAST_NOMINAL", "checkpoint_age_min": 105.0},
                "venice": {"ok": True, "usd": 2.5, "total": 2.5},
                "gateway": {"ok": True},
                "disk": {"ok": True, "disk_pct": 25.0},
            })
            self.assertIn("Store checkout paused", held_sections["store"]["headline"])
            self.assertEqual(held_sections["store"]["severity"], 2)
            self.assertIn("105m", held_sections["network"]["headline"])
            self.assertIsNone(held_sections["batch"])
            self.assertIsNone(held_sections["credits"])

            live_sections = poa_watchdog.build_banner_sections({
                "escrow": {"ok": True, "state": "live", "hold_streak": 0},
                "checkpoint": {"verdict": "HEALTHY", "checkpoint_age_min": 12.0},
                "venice": {"ok": True, "usd": 2.5, "total": 2.5},
                "gateway": {"ok": True},
                "disk": {"ok": True, "disk_pct": 25.0},
            })
            self.assertIn("Store online", live_sections["store"]["headline"])
            self.assertEqual(live_sections["store"]["severity"], 0)

    def test_lean_config_and_compact_soul_anti_burn(self):
        root = Path(__file__).resolve().parent.parent
        cfg = (root / "config" / "config.template.yaml").read_text(encoding="utf-8")
        self.assertNotIn("hermes-cli", cfg)
        self.assertNotIn("hermes-telegram", cfg)
        self.assertNotIn("- browser", cfg)
        self.assertNotIn("code_execution", cfg)
        self.assertIn("reasoning_effort: low", cfg)
        self.assertIn("max_turns: 40", cfg)
        self.assertIn("task_completion_guidance: true", cfg)
        self.assertIn("threshold_tokens: 40000", cfg)
        self.assertIn("idle_minutes: 360", cfg)
        self.assertLess(
            cfg.index("provider: custom:venice-uncensored-fast\n    model: glm-5-3-flash-uncensored"),
            cfg.index("provider: custom:venice-uncensored-planner\n    model: abliteration-abliterated-model-large-v2\n    base_url: https://api.venice.ai/api/v1\n    key_env:"),
        )
        soul = (root / "SOUL.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(soul.encode("utf-8")), 10000)
        self.assertIn("1–4 Short Plain Lines Max", soul)
        self.assertIn("clarify", soul)
        self.assertIn("1,000 POA", soul)

    def test_load_title_params_and_normalize_profile_bio(self):
        multiline = {"name": "alpha", "metadata": {"document": {"description": "Line 1\n> Quote\nLine 3"}}}
        self.assertEqual(
            poa_domains_cli._load_title_params(json.dumps(multiline), None),
            multiline,
        )

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "params.json"
            p.write_text(json.dumps(multiline, ensure_ascii=False), encoding="utf-8")
            self.assertEqual(poa_domains_cli._load_title_params(None, str(p)), multiline)

            big = Path(td) / "big.json"
            big.write_bytes(b"{" + b" " * (poa_domains_cli._MAX_TITLE_PARAMS_BYTES + 1) + b"}")
            with self.assertRaises(ValueError):
                poa_domains_cli._load_title_params(None, str(big))

        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(multiline))):
            self.assertEqual(poa_domains_cli._load_title_params(None, "-"), multiline)

        with self.assertRaises(ValueError):
            poa_domains_cli._load_title_params("{}", "params.json")
        with self.assertRaises(ValueError):
            poa_domains_cli._load_title_params(None, None)
        with self.assertRaises(ValueError):
            poa_domains_cli._load_title_params("[1, 2, 3]", None)

        # Bio normalization: CRLF/CR -> LF, strip single trailing EOF newline only for files, reject tabs
        self.assertEqual(
            poa_domains_cli._normalize_profile_bio("a\r\nb\rc\r\n", from_file=True),
            "a\nb\nc",
        )
        self.assertEqual(
            poa_domains_cli._normalize_profile_bio("a\nb\n\n", from_file=True),
            "a\nb\n",
        )
        self.assertEqual(
            poa_domains_cli._normalize_profile_bio("a\r\nb\n", from_file=False),
            "a\nb\n",
        )
        forty_lines_eof = "\n".join(f"line {i}" for i in range(1, 41)) + "\r\n"
        self.assertEqual(
            len(poa_domains_cli._normalize_profile_bio(forty_lines_eof, from_file=True).split("\n")),
            40,
        )
        with self.assertRaises(ValueError) as ctx:
            poa_domains_cli._normalize_profile_bio("a\tb", from_file=True)
        self.assertIn("spaces", str(ctx.exception))

    def test_cmd_set_profile_dry_run_and_confirm_roundtrip(self):
        wallet = poa_crypto.generate_poa_wallet()
        caps = dict(self.live_caps, domain=poa_crypto.REGISTRY_DOMAIN)
        seen_calls = []

        def fake_mcp(tool, args):
            seen_calls.append((tool, args))
            if tool == "build_profile_witness":
                return {
                    "ok": True,
                    "data": {
                        "cid": "ab" * 32,
                        "warnings": ["2 cards used (max 4)"],
                        "publicNotice": "Published permanently.",
                        "setMetadataParams": {
                            "name": args["name"],
                            "expectedDeedId": "deed_42",
                            "expectedVersion": 7,
                            "metadata": {
                                "cid": "ab" * 32,
                                "document": {
                                    "schema": "poa-profile-v1",
                                    "description": args["description"],
                                    "btc": args.get("btc"),
                                    "image": args.get("image"),
                                },
                            },
                        },
                    },
                }
            if tool == "simulate_intent":
                return {"ok": True, "data": {"wouldSucceed": True, "fee": "0"}}
            if tool == "submit_intent":
                return {"ok": True, "data": {"accepted": True}}
            raise AssertionError(f"Unexpected MCP call: {tool}")

        with tempfile.TemporaryDirectory() as td:
            bio_path = Path(td) / "bio.mdx"
            bio_path.write_bytes('<Card title="Love">\r\n> Quote — Turing\r\n</Card>\r\n'.encode("utf-8"))

            base_ns = dict(
                wallet="main",
                name="Alpha.AI",
                bio=None,
                bio_file=str(bio_path),
                poa=None,
                btc=None,
                clear_btc=True,
                eth=None,
                clear_eth=False,
                image=None,
                clear_image=True,
                notify=False,
            )

            with (
                mock.patch.dict("os.environ", {"POA_DOMAINS_HOME": td}),
                mock.patch.object(poa_domains_cli, "load_wallet", return_value=("main", wallet)),
                mock.patch.object(poa_domains_cli, "fetch_capabilities", return_value=caps),
                mock.patch.object(poa_domains_cli, "fetch_registry_nonce", return_value=5),
                mock.patch.object(poa_domains_cli, "mcp_call", side_effect=fake_mcp),
            ):
                buf1 = io.StringIO()
                with contextlib.redirect_stdout(buf1):
                    rc1 = poa_domains_cli.cmd_set_profile(
                        argparse.Namespace(dry_run=True, confirm=None, **base_ns)
                    )
                self.assertEqual(rc1, 0)
                out1 = json.loads(buf1.getvalue())
                self.assertTrue(out1["ok"])
                self.assertTrue(out1["dry_run"])
                self.assertEqual(out1["cid"], "ab" * 32)
                self.assertEqual(out1["profile_warnings"], ["2 cards used (max 4)"])
                self.assertEqual(out1["public_notice"], "Published permanently.")
                self.assertEqual(len(out1["intent_id"]), 64)
                tok = out1["confirm_token"]

                # Confirm exact normalized witness args (omitted poa/eth not sent, clear flags -> None)
                wit_tool, wit_args = seen_calls[0]
                self.assertEqual(wit_tool, "build_profile_witness")
                self.assertEqual(
                    wit_args,
                    {
                        "name": "alpha.ai",
                        "description": '<Card title="Love">\n> Quote — Turing\n</Card>',
                        "btc": None,
                        "image": None,
                    },
                )

                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = poa_domains_cli.cmd_set_profile(
                        argparse.Namespace(dry_run=False, confirm=tok, **base_ns)
                    )
                self.assertEqual(rc2, 0)
                out2 = json.loads(buf2.getvalue())
                self.assertTrue(out2["ok"])
                self.assertEqual(out2["cid"], "ab" * 32)
                self.assertEqual(seen_calls[-1][0], "submit_intent")
                # Check submitted intent_id matches local-intent-id/v1
                submitted_pkt = seen_calls[-1][1]
                expected_id = poa_crypto.sha256_hex(
                    poa_crypto.canonical_json(["local-intent-id/v1", submitted_pkt["body"]]).encode("utf-8")
                )
                self.assertEqual(out2["intent_id"], expected_id)


if __name__ == "__main__":
    unittest.main()
