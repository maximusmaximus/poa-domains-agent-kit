#!/usr/bin/env python3
"""Unit tests for poa_market_ops.py, vendored hermes-tg-kit sync, dead-PID/ETA guards & new skills."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))
sys.path.insert(0, str(REPO_ROOT / "vendor"))

import hermes_tg_kit
import poa_confirm
import poa_jobs
import poa_market_ops


class TestVendorHermesTgKitAndGuards(unittest.TestCase):
    def test_vendor_lock_and_skills_present(self) -> None:
        lock_p = REPO_ROOT / "hermes_tg_kit.lock.json"
        self.assertTrue(lock_p.is_file())
        lock = json.loads(lock_p.read_text(encoding="utf-8"))
        self.assertEqual(lock.get("repo"), "https://github.com/maximusmaximus/hermes-tg-kit")
        self.assertGreaterEqual(len(str(lock.get("commit") or "")), 7)
        self.assertTrue(hasattr(hermes_tg_kit, "run_playbook"))
        self.assertTrue(hasattr(hermes_tg_kit, "public_confirm_fields"))
        for sk in ("poa-bulk-buy", "poa-bulk-sell-reprice", "poa-auction-ops", "poa-full-site"):
            self.assertTrue((REPO_ROOT / "skills" / sk / "SKILL.md").is_file(), sk)
        self.assertLessEqual((REPO_ROOT / "SOUL.md").stat().st_size, 10_000)

    def test_dead_pid_and_absurd_eta_suppressed_in_poa_jobs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            now_s = time.time()
            # Simulate an exited Auction reladder whose elapsed/done yielded ~323h ETA
            poa_jobs.record_external_job(
                job="Auction reladder",
                done=20,
                total=372,
                step="round 4: waiting",
                status="running",
                started_at=now_s - (18 * 3600),
                pid=99999999,
                state_dir=sd,
            )
            with mock.patch.object(poa_jobs, "scan_live_processes", return_value=[]), \
                 mock.patch.object(poa_jobs, "is_pid_alive", return_value=False):
                snap = poa_jobs.collect_live_snapshot(state_dir=sd, now=now_s, scan_procs=True, extra_progress_files=[])
            self.assertIsNone(snap["active_job"])
            self.assertFalse(snap["has_live_work"])
            card = poa_jobs.format_jobs_card(snap)
            self.assertNotIn("323h", card)
            # Even with live work, >72h ETA is suppressed cleanly
            self.assertEqual(poa_jobs.format_eta(400 * 3600), "")

    def test_poa_market_ops_in_staged_allowlist(self) -> None:
        self.assertIn("poa_market_ops.py", poa_confirm.ALLOWED_STAGED_SCRIPTS)


class TestMarketOpsFloorsPaginationAndPlaybooks(unittest.TestCase):
    def test_price_floors_standard_vs_coupon(self) -> None:
        m_cp, _ = poa_market_ops._validate_price_micros("alpha.coupon", "50", kind="fixed")
        self.assertEqual(m_cp, 50_000_000)
        with self.assertRaises(ValueError):
            poa_market_ops._validate_price_micros("alpha.coupon", "49.99", kind="fixed")
        with self.assertRaises(ValueError):
            poa_market_ops._validate_price_micros("alpha", "99.99", kind="fixed")
        with self.assertRaises(ValueError):
            poa_market_ops._validate_price_micros("alpha.coupon", "50", kind="sub")

    def test_market_dump_pagination_and_bid_wave_never_self_bids(self) -> None:
        pages = [
            {"ok": True, "data": {"items": [{"id": "a1", "name": "alpha", "kind": "auction", "seller": "addr_w1", "high": {"payer": "addr_w2"}}], "nextCursor": "c2"}},
            {"ok": True, "data": {"items": [{"id": "a2", "name": "beta", "kind": "auction", "seller": "addr_w2", "high": None}], "nextCursor": None}},
        ]
        with mock.patch.object(poa_market_ops, "mcp_call", side_effect=pages) as m_mcp:
            rows = poa_market_ops.fetch_market_paginated(phase="live", kind="auction")
        self.assertEqual(len(rows), 2)
        self.assertEqual(m_mcp.call_count, 2)

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            plan = d / "map.json"
            out_f = d / "bids.json"
            plan.write_text(json.dumps({"alpha": "w1", "beta": "w2"}), encoding="utf-8")
            with mock.patch.object(poa_market_ops, "fetch_market_paginated", return_value=[p["data"]["items"][0] for p in pages]), \
                 mock.patch.object(poa_market_ops, "_wallet_alias_map", return_value=({"addr_w1": "w1", "addr_w2": "w2", "addr_w3": "w3"}, {})):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = poa_market_ops.cmd_bid_wave(
                        argparse.Namespace(plan_file=str(plan), amount="125", wallets="w1,w2,w3", out=str(out_f))
                    )
            self.assertEqual(rc, 0)
            bids = json.loads(out_f.read_text(encoding="utf-8"))
            self.assertEqual(len(bids), 2)
            by_name = {b["name"]: b["wallet"] for b in bids}
            # alpha: seller=w1, high=w2 -> MUST pick w3!
            self.assertEqual(by_name["alpha"], "w3")
            # beta: seller=w2 -> MUST NOT pick w2!
            self.assertNotEqual(by_name["beta"], "w2")

    def test_list_many_dry_run_redacts_token_when_button_gated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            items_f = sd / "items.json"
            items_f.write_text(json.dumps([{"name": "alpha", "wallet": "k01", "price": "250"}]), encoding="utf-8")
            with mock.patch.dict(poa_market_ops.os.environ, {"POA_DOMAINS_HOME": str(sd), "POA_REQUIRE_BUTTON_CONFIRM": "1"}), \
                 mock.patch.object(poa_market_ops, "send_preset") as m_send:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = poa_market_ops._cmd_bulk_list_or_open(
                        argparse.Namespace(
                            items_file=str(items_f), default_price=None, default_reserve=None,
                            state_file=None, wait_hold=60, dry_run=True, confirm=None, notify=True,
                        ),
                        action="list",
                    )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertNotIn("confirm_token", out)
            self.assertEqual(out["confirm_token_redacted"], "staged_for_telegram_button")
            m_send.assert_called_once()
            staged = poa_confirm.list_pending_actions(state_dir=sd)
            self.assertEqual(len(staged), 1)
            self.assertEqual(staged[0]["script"], "poa_market_ops.py")
            self.assertTrue(staged[0]["background"])

    def test_list_many_skips_escrow_title_reserved_and_completes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            items_f = sd / "items.json"
            items_f.write_text(json.dumps(["reserved_one", "good_one"]), encoding="utf-8")
            b = poa_confirm.canonical_binding(
                op="batch_list_many", wallet_alias="multi", actor="multi", target="2_list", amount_micros=0,
                params={"items": [["reserved_one", "", "150.000000"], ["good_one", "", "150.000000"]]},
            )
            with mock.patch.dict(poa_market_ops.os.environ, {"POA_DOMAINS_HOME": str(sd)}):
                tok = poa_confirm.mint_token(b, summary="test", state_dir=sd)["confirm_token"]

                def fake_submit(_w, ec, action, params, **_kw):
                    if params["name"] == "reserved_one":
                        return 409, {"code": "ESCROW_TITLE_RESERVED"}, "e1", ec
                    return 200, {"ok": True}, "e2", ec

                with mock.patch.object(poa_market_ops, "_wallet_alias_map", return_value=({"addr1": "k01"}, {})), \
                     mock.patch.object(poa_market_ops, "_find_owner_alias", return_value="k01"), \
                     mock.patch.object(poa_market_ops, "load_wallet", return_value=("k01", {"address": "addr1", "privkey": "0" * 64})), \
                     mock.patch.object(poa_market_ops.poa_batch, "_wait_escrow_live", return_value={"enabled": True, "registryId": "r"}), \
                     mock.patch.object(poa_market_ops.poa_batch, "_submit_escrow_with_retry", side_effect=fake_submit):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = poa_market_ops._cmd_bulk_list_or_open(
                            argparse.Namespace(
                                items_file=str(items_f), default_price="150", default_reserve=None,
                                state_file=str(sd / "st.json"), wait_hold=60, dry_run=False, confirm=tok, notify=False,
                            ),
                            action="list",
                        )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertEqual(out["done"], 1)
            self.assertEqual(out["skipped"], 1)
            self.assertEqual(out["failed"], 0)

    def test_reladder_dry_run_canonical_binding_has_no_floats_and_preserves_state_file(self) -> None:
        import argparse
        import contextlib
        import io
        import poa_confirm
        import poa_market_ops

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            nf = sd / "names.json"
            sf = sd / "reladder-state.json"
            nf.write_text(json.dumps({"alpha": "k01", "beta": "k02"}), encoding="utf-8")
            sf.write_text("{}", encoding="utf-8")
            buf = io.StringIO()
            with mock.patch.dict("os.environ", {"POA_DOMAINS_HOME": str(sd)}), \
                 contextlib.redirect_stdout(buf):
                rc = poa_market_ops.cmd_reladder(
                    argparse.Namespace(
                        names_file=str(nf),
                        state_file=str(sf),
                        cap="500",
                        max_poa="50000",
                        rounds=12,
                        step=1.20,
                        big_step=1.50,
                        wait_min=10,
                        wait_hold=600,
                        dry_run=True,
                        confirm=None,
                        notify=False,
                    )
                )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            staged = poa_confirm.list_pending_actions(state_dir=sd)
            self.assertEqual(len(staged), 1)
            rec = poa_confirm.load_latest_pending_action(kind="batch", state_dir=sd)
            self.assertIn("--state-file", rec["argv"])
            self.assertIn("1.200000", rec["argv"])
            self.assertIn("1.500000", rec["argv"])

    def test_buy_fixed_many_ladder_helpers_and_confirm_hardening(self) -> None:
        import argparse
        import contextlib
        import io
        import os
        import poa_batch
        import poa_confirm
        import poa_domains_cli
        import poa_market_ops

        # 1. Schema aliases & helpful precheck hints
        self.assertEqual(poa_domains_cli.validate_escrow_params("cancel", {"escrow_id": "a" * 64}), {"auction": "a" * 64})
        self.assertEqual(poa_domains_cli.validate_escrow_params("buy", {"auctionId": "b" * 64, "amount": "125"}), {"auction": "b" * 64, "amount": "125.000000"})
        with self.assertRaises(ValueError) as ctx_v:
            poa_domains_cli.validate_escrow_params("view", {"name": "foo"})
        self.assertIn("`view` takes {}", str(ctx_v.exception))
        with self.assertRaises(ValueError) as ctx_r:
            poa_domains_cli.validate_escrow_params("repair-title", {"name": "foo"})
        self.assertIn("autoSettle=true", str(ctx_r.exception))

        # 2. verify_and_consume auto-pops matching pending_actions + --no-stage locked
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            b = poa_confirm.canonical_binding(op="escrow_list", wallet_alias="k01", actor="poa1A", target="alpha", amount_micros=100_000_000, params={"action": "list"})
            with mock.patch.dict("os.environ", {"POA_DOMAINS_HOME": str(sd), "POA_NO_AUTO_NOTIFY": "1"}):
                tok = poa_confirm.mint_token(b, summary="list alpha")
                poa_confirm.stage_pending_action(token=tok["confirm_token"], script="poa_domains_cli.py", argv=["escrow-cmd"], summary="list alpha", expires_at=tok["expires_at"], state_dir=sd)
                self.assertEqual(len(poa_confirm.list_pending_actions(state_dir=sd)), 1)
                ok, code, _ = poa_confirm.verify_and_consume(tok["confirm_token"], b, state_dir=sd)
                self.assertTrue(ok and code == "OK")
                self.assertEqual(poa_confirm.list_pending_actions(state_dir=sd), [])

                # --no-stage is ignored when require_button_confirm marker exists
                (sd / "require_button_confirm").write_text("1\n", encoding="utf-8")
                buf_ns = io.StringIO()
                with mock.patch.object(poa_domains_cli, "load_wallet", return_value=("k01", {"address": "poa1A", "privkey": "0" * 64})), \
                     mock.patch.object(poa_domains_cli, "fetch_escrow_capabilities", return_value={"enabled": True, "paused": False, "held": False, "registryId": "r", "address": "e"}), \
                     mock.patch.object(poa_domains_cli, "require_escrow_ready", return_value=None), \
                     contextlib.redirect_stdout(buf_ns):
                    poa_domains_cli.cmd_escrow_cmd(argparse.Namespace(
                        wallet="k01", action="list", params_json='{"name":"alpha","price":"125"}',
                        idempotency_key=None, wait_hold=0, dry_run=True, no_stage=True, confirm=None, notify=False,
                    ))
                ns_out = json.loads(buf_ns.getvalue())
                self.assertTrue(ns_out.get("no_stage_ignored"))
                self.assertNotIn("confirm_token", ns_out)
                self.assertEqual(len(poa_confirm.list_pending_actions(state_dir=sd)), 1)

                # 3. buy-fixed-many dry-run + confirm flow
                lf = sd / "listings.json"
                lf.write_text(json.dumps([{"wallet": "k01", "auction": "c" * 64, "name": "alpha", "amount": "125"}]), encoding="utf-8")
                os.environ["POA_ALLOW_NO_STAGE"] = "1"
                (sd / "require_button_confirm").unlink()
                buf_bf = io.StringIO()
                with mock.patch.object(poa_batch, "load_wallet", return_value=("k01", {"address": "poa1A", "privkey": "0" * 64})), \
                     mock.patch.object(poa_batch, "fetch_escrow_capabilities", return_value={"enabled": True, "paused": False, "held": False, "registryId": "r", "address": "e"}), \
                     contextlib.redirect_stdout(buf_bf):
                    rc_bf = poa_batch.cmd_buy_fixed_many(argparse.Namespace(
                        listings_file=str(lf), items_file=None, max_poa="500", state_file=str(sd / "bf.json"),
                        wait_hold=60, dry_run=True, confirm=None, resume_job=None, notify=False,
                    ))
                self.assertEqual(rc_bf, 0)
                tok_bf = json.loads(buf_bf.getvalue())["confirm_token"]
                buf_bf2 = io.StringIO()
                with mock.patch.object(poa_batch, "load_wallet", return_value=("k01", {"address": "poa1A", "privkey": "0" * 64})), \
                     mock.patch.object(poa_batch, "_wait_escrow_live", return_value={"enabled": True, "registryId": "r"}), \
                     mock.patch.object(poa_batch, "_submit_escrow_with_retry", return_value=(200, {"ok": True}, "e1", {"enabled": True, "registryId": "r"})), \
                     contextlib.redirect_stdout(buf_bf2):
                    rc_bf2 = poa_batch.cmd_buy_fixed_many(argparse.Namespace(
                        listings_file=str(lf), items_file=None, max_poa="500", state_file=str(sd / "bf.json"),
                        wait_hold=60, dry_run=False, confirm=tok_bf, resume_job=None, notify=False,
                    ))
                self.assertEqual(rc_bf2, 0)
                self.assertEqual(json.loads(buf_bf2.getvalue())["bought"], 1)

                # 4. ladder dry-run + hold-aware pause
                buf_ld = io.StringIO()
                with mock.patch.object(poa_market_ops, "load_wallet", return_value=("k01", {"address": "poa1A", "privkey": "0" * 64})), \
                     contextlib.redirect_stdout(buf_ld):
                    rc_ld = poa_market_ops.cmd_ladder(argparse.Namespace(
                        names="lot1,lot2", names_file=None, accounts="k01,k02", base="100", step=1.2,
                        max_mult=2.0, interval_min=20, max_poa="2000", state_file=str(sd / "ld.json"),
                        run_once=True, wait_hold=60, dry_run=True, confirm=None, notify=False,
                    ))
                self.assertEqual(rc_ld, 0)
                tok_ld = json.loads(buf_ld.getvalue())["confirm_token"]
                buf_ld2 = io.StringIO()
                with mock.patch.object(poa_market_ops, "load_wallet", return_value=("k01", {"address": "poa1A", "privkey": "0" * 64})), \
                     mock.patch.object(poa_market_ops, "fetch_escrow_capabilities", return_value={"enabled": True, "held": True}), \
                     contextlib.redirect_stdout(buf_ld2):
                    rc_ld2 = poa_market_ops.cmd_ladder(argparse.Namespace(
                        names="lot1,lot2", names_file=None, accounts="k01,k02", base="100", step=1.2,
                        max_mult=2.0, interval_min=20, max_poa="2000", state_file=str(sd / "ld.json"),
                        run_once=True, wait_hold=60, dry_run=False, confirm=tok_ld, notify=False,
                    ))
                self.assertEqual(rc_ld2, 0)
                self.assertTrue(json.loads(buf_ld2.getvalue())["paused"])

                # 5. escrow-report & holdings-summary
                buf_er = io.StringIO()
                with mock.patch.object(poa_market_ops, "_wallet_alias_map", return_value=({}, {"k01": {"address": "poa1A"}})), \
                     mock.patch.object(poa_market_ops, "load_wallet", return_value=("k01", {"address": "poa1A", "privkey": "0" * 64})), \
                     mock.patch.object(poa_market_ops, "fetch_escrow_capabilities", return_value={"enabled": True, "registryId": "r"}), \
                     mock.patch.object(poa_domains_cli, "fetch_escrow_summary", return_value={"ok": True, "available_poa": "500.000000", "available_micros": 500_000_000, "locked_poa": "0.000000", "locked_micros": 0, "refund_poa": "0.000000", "refund_micros": 0}), \
                     contextlib.redirect_stdout(buf_er):
                    rc_er = poa_market_ops.cmd_escrow_report(argparse.Namespace(wallets="k01", include_poaswap=False, card=False))
                self.assertEqual(rc_er, 0)
                self.assertEqual(json.loads(buf_er.getvalue())["total_available_poa"], "500.000000")

                buf_hs = io.StringIO()
                with mock.patch.object(poa_market_ops, "_wallet_alias_map", return_value=({}, {"k01": {"address": "poa1A"}})), \
                     mock.patch.object(poa_market_ops, "mcp_call", return_value={"ok": True, "data": {"names": ["alpha", "sub1.alpha"]}}), \
                     contextlib.redirect_stdout(buf_hs):
                    rc_hs = poa_market_ops.cmd_holdings_summary(argparse.Namespace(wallets="k01", include_poaswap=False, group="all", card=False))
                self.assertEqual(rc_hs, 0)
                hs_out = json.loads(buf_hs.getvalue())
                self.assertEqual(hs_out["roots_count"], 1)
                self.assertEqual(hs_out["subs_count"], 1)


if __name__ == "__main__":
    unittest.main()
