#!/usr/bin/env python3
"""Unit tests for the 5 fund-management upgrades (dual-clock, 6-state, rate-limit, binding, watcher)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN_DIR))

import poa_batch as batch
import poa_http as http_mod
import poa_notify
import poa_tx_guard as guard
import poa_tx_watch as watcher


class TestFundManagement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dual_clock_effective_balance(self) -> None:
        me = "poa1SenderAddr11111111111111111111111111111111"
        other = "poa1OtherAddr22222222222222222222222222222222"
        escrow = "poa1EscrowAddr3333333333333333333333333333333"

        addr_data = {
            "address": me,
            "balance": "10.000000",
            "balance_as_of": {"checkpoint_height": 2017864},
            "txs": [
                # Already covered by checkpoint -> MUST NOT double count
                {
                    "id": "a" * 64,
                    "type": "transfer",
                    "from_addr": other,
                    "to_addr": me,
                    "amount": "10.000000",
                    "height": 2017860,
                    "atts": 8,
                    "final": 1,
                },
                # Two 50k open-window peer-final deposits (post-mortem scenario!)
                {
                    "id": "b" * 64,
                    "type": "transfer",
                    "from_addr": other,
                    "to_addr": me,
                    "amount": "50000.000000",
                    "height": None,
                    "atts": 8,
                    "final": 1,
                },
                {
                    "id": "c" * 64,
                    "type": "transfer",
                    "from_addr": other,
                    "to_addr": me,
                    "amount": "50000.000000",
                    "height": None,
                    "atts": 8,
                    "final": 1,
                },
                # Pending incoming (only 2/5 atts) -> NOT spendable yet
                {
                    "id": "d" * 64,
                    "type": "transfer",
                    "from_addr": other,
                    "to_addr": me,
                    "amount": "500.000000",
                    "height": None,
                    "atts": 2,
                    "final": 0,
                },
                # Outgoing peer-final escrow deposit -> subtracted & flagged ready_for_escrow_detect!
                {
                    "id": "e" * 64,
                    "type": "transfer",
                    "from_addr": me,
                    "to_addr": escrow,
                    "amount": "100.000000",
                    "memo": "poadomains:int_xyz123",
                    "height": None,
                    "atts": 6,
                    "final": 1,
                },
            ],
        }
        # Local unseen BROADCAST_UNKNOWN 0.1 POA probe + a REJECTED 999 POA tx (must be ignored)
        journal_entries = [
            {
                "txid": "f" * 64,
                "state": guard.STATE_BROADCAST_UNKNOWN,
                "body": {"from": me, "to": escrow, "amount": "0.100000", "nonce": 7},
            },
            {
                "txid": "1" * 64,
                "state": guard.STATE_REJECTED_DEFINITIVE,
                "body": {"from": me, "to": escrow, "amount": "999.000000", "nonce": 8},
            },
        ]

        res = guard.compute_effective_balance(me, addr_data, k_quorum=5, journal_entries=journal_entries)
        self.assertEqual(res["checkpoint_height"], 2017864)
        self.assertEqual(res["checkpointed_poa"], "10.000000")
        self.assertEqual(res["open_window_final_in_poa"], "100000.000000")
        self.assertEqual(res["open_window_pending_in_poa"], "500.000000")
        self.assertEqual(res["open_window_final_out_poa"], "100.000000")
        self.assertEqual(res["local_unseen_out_poa"], "0.100000")
        # 10 + 100000 - 100 - 0.1 = 99909.900000
        self.assertEqual(res["effective_spendable_poa"], "99909.900000")
        self.assertEqual(len(res["ready_for_escrow_detect"]), 1)
        self.assertEqual(res["ready_for_escrow_detect"][0]["intent"], "int_xyz123")

    def test_six_state_classifier_and_no_downgrade(self) -> None:
        v_rej = guard.classify_tx_state(receipt={"status": "rejected", "code": "BAD_NONCE"})
        self.assertEqual(v_rej["state"], guard.STATE_REJECTED_DEFINITIVE)
        self.assertFalse(v_rej["do_not_resend"])

        v_unk = guard.classify_tx_state()
        self.assertEqual(v_unk["state"], guard.STATE_BROADCAST_UNKNOWN)
        self.assertTrue(v_unk["do_not_resend"])

        v_inc = guard.classify_tx_state(receipt={"status": "included", "next_nonce": 4}, addr_tx={"id": "a" * 64, "atts": 2, "final": 0})
        self.assertEqual(v_inc["state"], guard.STATE_INCLUDED_OPEN_WINDOW)
        self.assertTrue(v_inc["do_not_resend"])
        self.assertFalse(v_inc["ready_for_escrow_detect"])
        self.assertEqual(v_inc["next_nonce"], 4)

        v_pf = guard.classify_tx_state(addr_tx={"id": "a" * 64, "atts": 8, "final": 1, "height": None})
        self.assertEqual(v_pf["state"], guard.STATE_PEER_FINAL)
        self.assertTrue(v_pf["do_not_resend"])
        self.assertTrue(v_pf["ready_for_escrow_detect"])

        # Never downgrade PEER_FINAL back to UNKNOWN during a 503 outage
        v_hold = guard.classify_tx_state(prior_state=guard.STATE_PEER_FINAL)
        self.assertEqual(v_hold["state"], guard.STATE_PEER_FINAL)
        self.assertTrue(v_hold["do_not_resend"])

        v_cp = guard.classify_tx_state(receipt={"status": "included", "checkpoint_covered": True})
        self.assertEqual(v_cp["state"], guard.STATE_CHECKPOINT_COVERED)
        self.assertTrue(v_cp["checkpoint_covered"])

        # Nonce-superseded proof: explicit 404 + tx_nonce < confirmed_next_nonce -> REJECTED_DEFINITIVE
        v_sup = guard.classify_tx_state(tx_nonce=4, confirmed_next_nonce=30, receipt_not_found=True)
        self.assertEqual(v_sup["state"], guard.STATE_REJECTED_DEFINITIVE)
        self.assertEqual(v_sup["reject_code"], "NONCE_SUPERSEDED")
        self.assertFalse(v_sup["do_not_resend"])

        # Under 503 (receipt_not_found=False), MUST stay BROADCAST_UNKNOWN even if next_nonce > tx_nonce
        v_503 = guard.classify_tx_state(tx_nonce=4, confirmed_next_nonce=30, receipt_not_found=False)
        self.assertEqual(v_503["state"], guard.STATE_BROADCAST_UNKNOWN)
        self.assertTrue(v_503["do_not_resend"])

    def test_same_nonce_unseen_journal_deduplication(self) -> None:
        me = "poa1SenderAddr11111111111111111111111111111111"
        to = "poa1DestAddr2222222222222222222222222222222222"
        journal = [
            {"txid": "a" * 64, "state": guard.STATE_BROADCAST_UNKNOWN, "body": {"from": me, "to": to, "amount": "100.000000", "nonce": 4}},
            {"txid": "b" * 64, "state": guard.STATE_BROADCAST_UNKNOWN, "body": {"from": me, "to": to, "amount": "150.000000", "nonce": 4}},
        ]
        res = guard.compute_effective_balance(me, {"balance": "500.000000", "txs": []}, journal_entries=journal)
        # Only max(100, 150) = 150 can ever execute at nonce 4
        self.assertEqual(res["local_unseen_out_poa"], "150.000000")
        self.assertEqual(res["effective_spendable_poa"], "350.000000")

    def test_duplicate_guard_and_local_nonce_floor(self) -> None:
        jdir = self.state_dir / "journal" / "native"
        jdir.mkdir(parents=True)
        me = "poa1SenderAddr11111111111111111111111111111111"
        to = "poa1DestAddr2222222222222222222222222222222222"

        # Rejected tx at nonce 9 must neither block duplicates nor raise floor
        (jdir / ("1" * 64 + ".json")).write_text(
            json.dumps(
                {
                    "txid": "1" * 64,
                    "state": guard.STATE_REJECTED_DEFINITIVE,
                    "body": {"from": me, "to": to, "amount": "50000.000000", "memo": "dep", "nonce": 9},
                }
            ),
            encoding="utf-8",
        )
        self.assertIsNone(guard.find_active_duplicate_transfer(me, to, 50_000_000_000, "dep", state_dir=self.state_dir))
        self.assertEqual(guard.local_journal_next_nonce(me, state_dir=self.state_dir), 0)

        # Active PEER_FINAL tx at nonce 4 blocks duplicate and sets floor to 5
        (jdir / ("2" * 64 + ".json")).write_text(
            json.dumps(
                {
                    "txid": "2" * 64,
                    "state": guard.STATE_PEER_FINAL,
                    "body": {"from": me, "to": to, "amount": "50000.000000", "memo": "dep", "nonce": 4},
                }
            ),
            encoding="utf-8",
        )
        dup = guard.find_active_duplicate_transfer(me, to, 50_000_000_000, "dep", state_dir=self.state_dir)
        self.assertIsNotNone(dup)
        self.assertEqual(dup["txid"], "2" * 64)
        self.assertTrue(dup["do_not_resend"])
        self.assertEqual(guard.local_journal_next_nonce(me, state_dir=self.state_dir), 5)

    def test_txlookup_rate_limit_and_retry_after_cache(self) -> None:
        txid = "a" * 64
        t0 = 1_700_000_000.0
        allowed, _, _ = guard.check_txlookup_allowed(txid, state_dir=self.state_dir, now=t0)
        self.assertTrue(allowed)

        # 503 with Retry-After: 60 enforces negative cache
        guard.record_txlookup_call(txid, http_status=503, retry_after_s=60, state_dir=self.state_dir, now=t0)
        allowed2, nb, _ = guard.check_txlookup_allowed(txid, state_dir=self.state_dir, now=t0 + 15)
        self.assertFalse(allowed2)
        self.assertEqual(nb, int(t0 + 60))

        # Allowed again after 61s
        allowed3, _, _ = guard.check_txlookup_allowed(txid, state_dir=self.state_dir, now=t0 + 61)
        self.assertTrue(allowed3)

        # Filling the per-minute budget blocks a brand new txid
        for i in range(guard.TXLOOKUP_PER_MIN):
            guard.record_txlookup_call(f"{i:064x}", http_status=200, state_dir=self.state_dir, now=t0 + 100)
        allowed4, _, reason = guard.check_txlookup_allowed("f" * 64, state_dir=self.state_dir, now=t0 + 101)
        self.assertFalse(allowed4)
        self.assertIn("rate window full", reason)

    def test_escrow_deposit_binding_precheck(self) -> None:
        payer = "poa1PayerAddr111111111111111111111111111111111"
        wrong = "poa1WrongAddr222222222222222222222222222222222"
        escrow = "poa1EscrowAddr3333333333333333333333333333333"
        guard.record_escrow_intent(
            "int_test1",
            payer=payer,
            escrow_address=escrow,
            amount_poa="100.000000",
            state_dir=self.state_dir,
        )

        ok, _ = guard.verify_escrow_deposit_binding(
            from_addr=payer, to_addr=escrow, amount_poa="100.000000", memo="poadomains:int_test1", state_dir=self.state_dir
        )
        self.assertTrue(ok)

        ok_wrong_payer, msg = guard.verify_escrow_deposit_binding(
            from_addr=wrong, to_addr=escrow, amount_poa="100.000000", memo="poadomains:int_test1", state_dir=self.state_dir
        )
        self.assertFalse(ok_wrong_payer)
        self.assertIn("ESCROW_DEPOSIT_BINDING_PRECHECK", msg)

        ok_wrong_amt, msg2 = guard.verify_escrow_deposit_binding(
            from_addr=payer, to_addr=escrow, amount_poa="200.000000", memo="poadomains:int_test1", state_dir=self.state_dir
        )
        self.assertFalse(ok_wrong_amt)
        self.assertIn("intent exact amount", msg2)

    def test_checkpoint_age_classification(self) -> None:
        self.assertEqual(guard.classify_checkpoint_age(checkpoint_height=2017864, age_s=1200), "HEALTHY")
        self.assertEqual(guard.classify_checkpoint_age(checkpoint_height=2017864, age_s=2099), "HEALTHY")
        # 36 minutes (exact post-mortem gap past 30m nominal + 5m grace)
        self.assertEqual(guard.classify_checkpoint_age(checkpoint_height=2017864, age_s=2160), "LAGGING_PAST_NOMINAL")
        self.assertEqual(guard.classify_checkpoint_age(checkpoint_height=None, age_s=None), "NODE_DEGRADED")

    def test_telegram_presets_and_in_flight_formatter(self) -> None:
        self.assertIn("confirm-large-spend", poa_notify.PRESETS)
        self.assertIn("escrow-detect-ready", poa_notify.PRESETS)
        large_labels = [b["text"] for row in poa_notify.PRESETS["confirm-large-spend"][1] for b in row]
        self.assertIn("🧪 Send 0.1 POA Probe First", large_labels)
        detect_labels = [b["text"] for row in poa_notify.PRESETS["escrow-detect-ready"][1] for b in row]
        self.assertIn("🔎 Run Escrow Detect", detect_labels)
        post_labels = [b["text"] for row in poa_notify.PRESETS["post"][1] for b in row]
        self.assertIn("🩺 Checkpoint & Watch", post_labels)

        with mock.patch.object(poa_notify, "resolve_telegram_config", return_value=("", "123456789")):
            res = poa_notify.notify_process_in_flight(
                "Native POA Transfer",
                process_id="a" * 64,
                details="503 Retry-After: 60",
            )
        self.assertTrue(res.get("skipped"))
        preview = res.get("preview", "")
        self.assertIn("in-flight", preview)
        self.assertIn("DO NOT RESEND", preview)

    def test_background_watcher_lifecycle(self) -> None:
        txid = "d" * 64
        me = "poa1SenderAddr11111111111111111111111111111111"
        esc = "poa1EscrowAddr3333333333333333333333333333333"

        # Seed journal + watch queue with BROADCAST_UNKNOWN escrow deposit
        jdir = self.state_dir / "journal" / "native"
        jdir.mkdir(parents=True)
        (jdir / f"{txid}.json").write_text(
            json.dumps({"txid": txid, "state": guard.STATE_BROADCAST_UNKNOWN, "do_not_resend": True}),
            encoding="utf-8",
        )
        guard.enqueue_tx_watch(
            txid=txid,
            from_addr=me,
            to_addr=esc,
            amount_poa="100.000000",
            memo="poadomains:int_watch1",
            wallet_alias="trading",
            nonce=3,
            initial_state=guard.STATE_BROADCAST_UNKNOWN,
            state_dir=self.state_dir,
        )

        # Cycle 1: lands PEER_FINAL (8/5 atts) while checkpoint still at h2017864
        def fake_http_pf(url: str, timeout: int = 10):
            if "/api/status" in url:
                return 200, {"checkpoint_height": 2017864, "K": 5}, {}
            if "/api/explorer/address/" in url:
                return 200, {"address": me, "txs": [{"id": txid, "atts": 8, "final": 1, "height": None, "memo": "poadomains:int_watch1"}]}, {}
            if "/v1/escrow/intent" in url:
                return 200, {"status": "final"}, {}
            return 404, {}, {}

        with mock.patch.object(watcher, "http_get_json_with_headers", side_effect=fake_http_pf), \
             mock.patch.object(watcher, "fetch_receipt_guarded", return_value={"ok": False, "throttled": True}):
            c1 = watcher.run_watch_cycle(notify=False, state_dir=self.state_dir)

        self.assertEqual(c1["watched_remaining"], 1)
        self.assertEqual(c1["transitions"][0]["to"], guard.STATE_PEER_FINAL)
        q1 = guard.load_watch_queue(self.state_dir)["items"][txid]
        self.assertTrue(q1["notified_peer_final"])
        self.assertEqual(json.loads((jdir / f"{txid}.json").read_text(encoding="utf-8"))["state"], guard.STATE_PEER_FINAL)

        # Cycle 2: checkpoint covers tx -> retires from watch queue
        with mock.patch.object(watcher, "http_get_json_with_headers", side_effect=fake_http_pf), \
             mock.patch.object(watcher, "fetch_receipt_guarded", return_value={"ok": True, "receipt": {"status": "included", "checkpoint_covered": True}}):
            c2 = watcher.run_watch_cycle(notify=False, state_dir=self.state_dir)

        self.assertEqual(c2["watched_remaining"], 0)
        self.assertEqual(c2["transitions"][0]["to"], guard.STATE_CHECKPOINT_COVERED)
        self.assertEqual(json.loads((jdir / f"{txid}.json").read_text(encoding="utf-8"))["state"], guard.STATE_CHECKPOINT_COVERED)

    def test_checkpoint_cutoff_ts_prevents_double_counting(self) -> None:
        """Real minepoa.com explorer rows omit `height`; `ts <= checkpoint_cutoff_ts` must NOT double-count."""
        me = "poa1SenderAddr11111111111111111111111111111111"
        other = "poa1OtherAddr22222222222222222222222222222222"
        cutoff = 1795971253
        addr_data = {
            "address": me,
            "balance": "4700.000000",
            "balance_as_of": {"checkpoint_height": 2039679},
            "txs": [
                # Historical tx BEFORE checkpoint anchor with height=None -> already in 4700 snapshot!
                {"id": "1" * 64, "type": "transfer", "from_addr": other, "to_addr": me, "amount": "5000.000000", "ts": cutoff - 5000, "atts": 8, "final": 1},
                {"id": "2" * 64, "type": "transfer", "from_addr": me, "to_addr": other, "amount": "300.000000", "ts": cutoff - 1000, "atts": 8, "final": 1},
                # Fresh post-checkpoint deposit (ts > cutoff) -> MUST count in open-window delta!
                {"id": "3" * 64, "type": "transfer", "from_addr": other, "to_addr": me, "amount": "250.000000", "ts": cutoff + 120, "atts": 8, "final": 1},
            ],
        }
        res = guard.compute_effective_balance(me, addr_data, checkpoint_cutoff_ts=cutoff, state_dir=self.state_dir)
        self.assertEqual(res["checkpointed_poa"], "4700.000000")
        self.assertEqual(res["open_window_final_in_poa"], "250.000000")
        self.assertEqual(res["open_window_final_out_poa"], "0.000000")
        self.assertEqual(res["effective_spendable_poa"], "4950.000000")

    def test_human_formatters_and_escrow_status(self) -> None:
        self.assertEqual(http_mod.format_poa_human("100.000000"), "100")
        self.assertEqual(http_mod.format_poa_human("4000.000000"), "4,000")
        self.assertEqual(http_mod.format_poa_human("0.100000"), "0.1")
        self.assertEqual(http_mod.format_poa_human("1724.137931"), "1,724.137931")
        self.assertEqual(http_mod.format_poa_human("0.000000"), "0")
        self.assertEqual(http_mod.short_id("8fb8a14e6dc1c452d92a0abab408362afe5745f7e1fcc3984a302ec420eafbd1"), "8fb8a1…fbd1")

        h_live, _ = http_mod.format_escrow_state_human({"enabled": True, "paused": False, "held": False})
        self.assertIn("Checkout live", h_live)
        self.assertNotIn("enabled=", h_live)
        h_held, d_held = http_mod.format_escrow_state_human({"enabled": True, "paused": False, "held": True, "holdReason": "freshness"})
        self.assertIn("on hold", h_held)
        self.assertIn("freshness", d_held)

    def test_watcher_quiet_and_coalesced_notifications(self) -> None:
        me = "poa1SenderAddr11111111111111111111111111111111"
        esc = "poa1EscrowAddr3333333333333333333333333333333"
        # Enqueue 2 interactive deposits + 1 quiet batch deposit + 1 already-credited deposit
        for idx, (tid, intent, quiet) in enumerate([
            ("a" * 64, "int_1", False),
            ("b" * 64, "int_2", False),
            ("c" * 64, "int_3", True),
            ("d" * 64, "int_4", False),
        ], start=1):
            guard.enqueue_tx_watch(
                txid=tid, from_addr=me, to_addr=esc, amount_poa="100.000000",
                memo=f"poadomains:{intent}", wallet_alias=f"TG1-0{idx}", nonce=idx,
                initial_state=guard.STATE_INCLUDED_OPEN_WINDOW, quiet_watch=quiet, state_dir=self.state_dir,
            )

        def fake_http(url: str, timeout: int = 8):
            if "/api/status" in url:
                return 200, {"checkpoint_height": 2039679, "K": 5}, {}
            if "/api/explorer/address/" in url:
                return 200, {"address": me, "txs": [
                    {"id": ch * 64, "atts": 8, "final": 1} for ch in ("a", "b", "c", "d")
                ]}, {}
            if "/v1/escrow/intent" in url:
                # int_4 is ALREADY credited in escrow -> must suppress detect prompt!
                return 200, {"status": "credited" if "int_4" in url else "final"}, {}
            return 404, {}, {}

        sent_calls = []
        with mock.patch.object(watcher, "http_get_json_with_headers", side_effect=fake_http), \
             mock.patch.object(watcher, "fetch_receipt_guarded", return_value={"ok": False, "throttled": True}), \
             mock.patch.object(watcher, "send_preset", side_effect=lambda p, text="": sent_calls.append((p, text))):
            watcher.run_watch_cycle(notify=True, state_dir=self.state_dir)

        # Should coalesce int_1 and int_2 into ONE message (int_3 was quiet, int_4 was already credited!)
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0][0], "escrow-detect-ready")
        self.assertIn("2 deposits ready", sent_calls[0][1])
        self.assertNotIn("int_3", sent_calls[0][1])
        self.assertNotIn("int_4", sent_calls[0][1])

    def test_batch_wave_partition_distinct_wallets(self) -> None:
        # 11 zodiac domains across 10 wallets (pisces shares TG1-01)
        items = [{"name": f"z{i}", "wallet": f"TG1-{min(i, 10):02d}"} for i in range(1, 12)]
        waves = batch.partition_into_waves(items, wave_size=6)
        self.assertEqual(sum(len(w) for w in waves), 11)
        for w in waves:
            self.assertLessEqual(len(w), 6)
            wallets = [x["wallet"] for x in w]
            self.assertEqual(len(wallets), len(set(wallets)), "Duplicate wallet in same wave!")

    def test_compact_market_filter(self) -> None:
        import argparse, io
        import poa_domains_cli as dom
        fake_mcp = {
            "ok": True,
            "data": {
                "counts": {"live": 1, "queued": 2},
                "serverTime": 1795975000000,
                "items": [
                    {"id": "a" * 64, "name": "weights", "kind": "auction", "status": "OPEN", "price": "100.000000", "minimumNextBid": "100.000000", "awaitingFirstBid": True, "high": None, "closes": 0},
                    {"id": "b" * 64, "name": "expensive", "kind": "auction", "status": "OPEN", "price": "1000.000000", "minimumNextBid": "1000.000000", "awaitingFirstBid": True, "high": None, "closes": 0},
                ],
            },
        }
        buf = io.StringIO()
        ns = argparse.Namespace(phase="queued", kind="auction", name=None, max_price="500", limit=10, raw=False)
        with mock.patch.object(dom, "mcp_call", return_value=fake_mcp), mock.patch("sys.stdout", buf):
            rc = dom.cmd_market(ns)
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["matched"], 1)
        self.assertEqual(parsed["items"][0]["name"], "weights")


if __name__ == "__main__":
    unittest.main()
