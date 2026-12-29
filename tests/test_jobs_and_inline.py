#!/usr/bin/env python3
"""Unit tests for unified live job/ETA tracker, staged inline approvals, poa-domains-inline, and Pi hotfixes."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))

import poa_batch
import poa_confirm
import poa_jobs
import poa_keys
import poa_notify
import poa_tx_watch


def _load_inline_plugin():
    p = REPO_ROOT / "hermes_plugin" / "poa-domains-inline" / "__init__.py"
    spec = importlib.util.spec_from_file_location("poa_domains_inline_mod", p)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestUnifiedJobsAndEta(unittest.TestCase):
    def test_progress_bar_and_external_buy100_parsing(self) -> None:
        self.assertEqual(poa_jobs.render_progress_bar(5, 10), "█████░░░░░ 50%")
        self.assertEqual(poa_jobs.render_progress_bar(10, 10), "██████████ 100%")
        self.assertEqual(poa_jobs.render_progress_bar(0, 0), "")

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "buy_wallets.txt").write_text("k02\nk03\nk04\n", encoding="utf-8")
            (d / "buy100.py").write_text("# mock\n", encoding="utf-8")
            prog = d / "buy100.progress.json"
            prog.write_text(
                json.dumps({"done": {"k02": ["a"] * 100, "k03": ["b"] * 40}}),
                encoding="utf-8",
            )
            parsed = poa_jobs.parse_buy100_progress_file(prog, target_per_wallet=100)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["done"], 140)
            self.assertEqual(parsed["total"], 300)
            self.assertEqual(parsed["active_wallet"], "k03")
            self.assertEqual(parsed["active_wallet_done"], 40)
            self.assertEqual(parsed["completed_wallets"], 1)
            self.assertTrue(parsed["eta_human"])

    def test_snapshot_card_and_state_button_selection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            now_s = time.time()
            # 1) Active recorded job -> job-running inline buttons + progress bar + ETA
            poa_jobs.record_external_job(
                job="Buying domains",
                done=20,
                total=40,
                step="wave 2/4",
                status="running",
                started_at=now_s - 200,
                state_dir=sd,
            )
            snap = poa_jobs.collect_live_snapshot(state_dir=sd, now=now_s, scan_procs=False, extra_progress_files=[])
            self.assertEqual(snap["primary_state"], "running")
            card = poa_jobs.format_jobs_card(snap)
            self.assertIn("Buying domains: 20/40", card)
            self.assertIn("50%", card)
            self.assertIn("left", card)
            rows = poa_jobs.recommend_inline_rows(snap)
            cbs = [b["callback_data"] for r in rows for b in r]
            self.assertIn("pda:status", cbs)
            self.assertIn("pda:job:pause", cbs)
            self.assertIn("pda:job:stop", cbs)

            # 2) Cooperative pause flag flips primary_state to pausing
            poa_jobs.set_job_control("pause", reason="test", state_dir=sd)
            snap_p = poa_jobs.collect_live_snapshot(state_dir=sd, now=now_s, scan_procs=False, extra_progress_files=[])
            self.assertEqual(snap_p["primary_state"], "pausing")
            self.assertIn("Pause requested", poa_jobs.format_jobs_card(snap_p))
            poa_jobs.set_job_control("run", state_dir=sd)

            # 3) Pending staged approval overrides to approval_needed with matching confirm buttons
            binding = poa_confirm.canonical_binding(
                op="native_transfer",
                wallet_alias="k01",
                actor="poa1abc",
                target="poa1def",
                amount_micros=2_000_000_000,
            )
            tok = poa_confirm.mint_token(binding, summary="Send 2,000 POA", ttl_s=900, state_dir=sd)
            poa_confirm.stage_pending_action(
                token=tok["confirm_token"],
                script="poa_keys.py",
                argv=["transfer", "--from", "k01", "--to", "poa1def", "--amount", "2000.000000"],
                summary="Send 2,000 POA from k01",
                kind="large",
                op="native_transfer",
                wallet_alias="k01",
                amount_poa="2,000",
                expires_at=tok["expires_at"],
                state_dir=sd,
            )
            snap_a = poa_jobs.collect_live_snapshot(state_dir=sd, now=now_s, scan_procs=False, extra_progress_files=[])
            self.assertEqual(snap_a["primary_state"], "approval_needed")
            self.assertIn("Approval needed", poa_jobs.format_jobs_card(snap_a))
            arows = poa_jobs.recommend_inline_rows(snap_a)
            acbs = [b["callback_data"] for r in arows for b in r]
            self.assertIn("pda:confirm:large", acbs)
            self.assertIn("pda:dir_static:probe_01", acbs)


class TestInlinePresetsAndStagedApprovals(unittest.TestCase):
    def test_all_inline_presets_valid_callbacks(self) -> None:
        required = (
            "confirm-spend",
            "confirm-large-spend",
            "confirm-batch",
            "confirm-key",
            "confirm-plan",
            "confirm-tracker",
            "job-running",
            "job-paused",
            "job-interrupted",
            "job-partial-ready",
            "job-failed",
            "retry",
            "approval-expired",
            "escrow-detect-ready",
            "post",
        )
        for key in required:
            self.assertIn(key, poa_notify.INLINE_PRESETS)
            for row in poa_notify.INLINE_PRESETS[key]:
                for btn in row:
                    self.assertTrue(btn["text"])
                    cb = btn.get("callback_data", "")
                    self.assertTrue(cb.startswith("pda:"))
                    self.assertLessEqual(len(cb.encode("utf-8")), 64)

    def test_staged_action_allowlist_and_cancel_clears_all(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            tok = poa_confirm.mint_token(
                poa_confirm.canonical_binding(op="test", wallet_alias="k01", actor="a", target="b", amount_micros=100),
                summary="Test spend",
                state_dir=sd,
            )
            # Disallowed script MUST be rejected
            self.assertIsNone(
                poa_confirm.stage_pending_action(
                    token=tok["confirm_token"],
                    script="evil_shell.sh",
                    argv=[],
                    summary="Bad",
                    state_dir=sd,
                )
            )
            p = poa_confirm.stage_pending_action(
                token=tok["confirm_token"],
                script="poa_domains_cli.py",
                argv=["buy-new", "--wallet", "k01", "--name", "alpha"],
                summary="Buy alpha",
                kind="spend",
                state_dir=sd,
            )
            self.assertIsNotNone(p)
            listed = poa_confirm.list_pending_actions(state_dir=sd)
            self.assertEqual(len(listed), 1)
            self.assertNotIn("token", listed[0])  # raw token never leaked in list output!
            poa_confirm.cancel_all(state_dir=sd)
            self.assertEqual(poa_confirm.list_pending_actions(state_dir=sd), [])

    def test_progress_card_edit_in_place_and_draft_pill_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            calls = []

            def fake_http(method, url, body=None, **kwargs):
                ep = url.rsplit("/", 1)[-1]
                calls.append((ep, body))
                if ep == "sendMessage":
                    return 200, {"ok": True, "result": {"message_id": 555}}, {}
                if ep == "editMessageText":
                    return 200, {"ok": True, "result": {"message_id": 555}}, {}
                if ep == "sendMessageDraft":
                    return 400, {"ok": False, "description": "Bad Request"}, {}
                return 400, {"ok": False}, {}

            with mock.patch.object(poa_notify, "http_request_json", side_effect=fake_http):
                r1 = poa_notify.send_or_edit_progress_card("⏳ Job: 1/4", state_dir=sd, bot_token="1:t", chat_id="123456789")
                self.assertTrue(r1["created"])
                r2 = poa_notify.send_or_edit_progress_card("⏳ Job: 1/4", state_dir=sd, bot_token="1:t", chat_id="123456789")
                self.assertTrue(r2["unchanged"])
                r3 = poa_notify.send_or_edit_progress_card("⏳ Job: 2/4", state_dir=sd, bot_token="1:t", chat_id="123456789")
                self.assertTrue(r3["edited"])
                self.assertEqual([c[0] for c in calls], ["sendMessage", "editMessageText"])
                self.assertEqual(calls[1][1]["message_id"], 555)
                pill = poa_notify.send_draft_pill("Working...", bot_token="1:t", chat_id="123456789")
                self.assertTrue(pill["fallback"])

    def test_direction_choice_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            cid = poa_notify.register_direction_choice("Launch ready items now", state_dir=sd)
            self.assertEqual(poa_notify.resolve_direction_choice(cid, state_dir=sd), "Launch ready items now")


class TestPoaDomainsInlinePlugin(unittest.TestCase):
    def test_plugin_register_and_core_callbacks(self) -> None:
        mod = _load_inline_plugin()
        ctx = mock.Mock()
        mod.register(ctx)
        ctx.register_telegram_handler.assert_called_once()

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            # pda:noop
            self.assertEqual(mod._execute_pda_action("pda:noop", state_dir=sd)["mode"], "noop")
            # pda:job:pause -> sets control flag
            r_pause = mod._execute_pda_action("pda:job:pause", state_dir=sd)
            self.assertTrue(r_pause["ok"])
            self.assertEqual(poa_jobs.read_job_control(sd)["action"], "pause")
            # pda:job:resume -> clears flag
            with mock.patch.object(mod.sys, "path", list(sys.path)):
                r_res = mod._execute_pda_action("pda:job:resume", state_dir=sd)
            self.assertTrue(r_res["ok"])
            self.assertEqual(poa_jobs.read_job_control(sd)["action"], "run")
            # pda:dir:<id>
            cid = poa_notify.register_direction_choice("Wait for settle", state_dir=sd)
            r_dir = mod._execute_pda_action(f"pda:dir:{cid}", state_dir=sd)
            self.assertIn("Wait for settle", r_dir["text"])
            # pda:confirm:spend with expired/missing token shows approval-expired recovery buttons
            r_exp = mod._execute_pda_action("pda:confirm:spend", state_dir=sd)
            self.assertFalse(r_exp["ok"])
            self.assertEqual(r_exp["inline_rows"], poa_notify.INLINE_PRESETS["approval-expired"])
            # Auth fails closed when empty allowlist
            upd = mock.Mock()
            upd.effective_user.id = 999999
            upd.effective_chat.id = 999999
            with mock.patch.object(mod, "_allowed_users", return_value={"123456789"}):
                self.assertFalse(mod._is_authorized(upd))
                upd.effective_user.id = 123456789
                self.assertTrue(mod._is_authorized(upd))


class TestPiHotfixesPorted(unittest.TestCase):
    def test_escrow_expiry_anchors_on_service_clock_and_caps_ttl(self) -> None:
        ec = {"freshness": {"asOf": "2026-12-25T20:00:00Z"}}
        exp = poa_batch._escrow_expiry(ec, 99999)
        now_i = int(time.time())
        self.assertGreaterEqual(exp, now_i + 120)
        self.assertTrue(poa_batch._is_retryable_escrow_error(400, {"code": "ESCROW_COMMAND_EXPIRY"}))

    def test_fetch_transfer_context_retries_rate_limited_txs(self) -> None:
        calls = []

        def fake_http(url, timeout=10):
            if "/api/status" in url:
                return 200, {"checkpoint": {"cutoff": {"ts": 100}}}
            if "/api/explorer/txs" in url:
                calls.append(1)
                if len(calls) < 2:
                    return 503, {"error": "rate_limited", "retry_after_seconds": 2}
                return 200, [{"id": "a" * 64, "final": 1, "atts": 8}]
            return 200, {}

        with mock.patch.object(poa_keys, "_http_json", side_effect=fake_http), \
             mock.patch.object(poa_keys, "fetch_address_state", return_value={"effective_spendable_micros": 100, "effective_spendable_poa": "0.000100", "next_nonce": 1}), \
             mock.patch.object(poa_keys, "load_native_journal_entries", return_value=[]), \
             mock.patch.object(poa_keys.time, "sleep", return_value=None):
            ctx = poa_keys.fetch_transfer_context(poa_keys.generate_poa_wallet()["address"])
        self.assertEqual(len(calls), 2)
        self.assertTrue(ctx["parents"])


class TestBatchControlAndStaleWatchFixes(unittest.TestCase):
    def test_stale_buy100_ignored_when_proc_not_live_and_peer_final_split(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            now_s = time.time()
            # Fresh buy100.progress.json on disk, but buy100.py is NOT running in /proc
            (sd / "buy_wallets.txt").write_text("k02\n", encoding="utf-8")
            (sd / "buy100.py").write_text("# mock\n", encoding="utf-8")
            prog = sd / "buy100.progress.json"
            prog.write_text(json.dumps({"done": {"k02": ["a"] * 50}}), encoding="utf-8")
            with mock.patch.object(poa_jobs, "scan_live_processes", return_value=[]):
                snap = poa_jobs.collect_live_snapshot(
                    state_dir=sd,
                    now=now_s,
                    scan_procs=True,
                    extra_progress_files=[prog],
                )
            self.assertEqual(snap["external_jobs"], [])
            self.assertFalse(snap["has_live_work"])

            # Separate BROADCAST_UNKNOWN from PEER_FINAL in watch_queue card
            wq = {
                "items": {
                    "tx1": {"txid": "tx1", "state": "BROADCAST_UNKNOWN", "created_at": int(now_s - 600)},
                    "tx2": {"txid": "tx2", "state": "PEER_FINAL", "created_at": int(now_s - 3000)},
                }
            }
            (sd / "watch_queue.json").write_text(json.dumps(wq), encoding="utf-8")
            snap_wq = poa_jobs.collect_live_snapshot(state_dir=sd, now=now_s, scan_procs=False, extra_progress_files=[])
            self.assertEqual(snap_wq["confirming_tx_count"], 1)
            self.assertEqual(snap_wq["awaiting_snapshot_count"], 1)
            card = poa_jobs.format_jobs_card(snap_wq)
            self.assertIn("1 transfer still confirming · waiting 10m", card)
            self.assertIn("1 transfer settled, awaiting snapshot", card)

    def test_tx_watch_local_escrow_credited_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bdir = sd / "batches"
            jdir = sd / "journal" / "domains"
            bdir.mkdir(parents=True)
            jdir.mkdir(parents=True)
            (bdir / "fund_abc.json").write_text(
                json.dumps({"k07": {"credited": True, "deposit_txid": "tx_batch_ok"}}),
                encoding="utf-8",
            )
            (jdir / "batch_b_detect_1.json").write_text(
                json.dumps(
                    {
                        "action": "detect",
                        "status": "SUCCEEDED",
                        "envelope": {"command": {"params": {"txid": "tx_journal_ok"}}},
                    }
                ),
                encoding="utf-8",
            )
            credited = poa_tx_watch._load_locally_credited_txids(sd)
            self.assertEqual(credited, {"tx_batch_ok", "tx_journal_ok"})

    def test_split_and_bid_many_honor_cooperative_pause_and_stop(self) -> None:
        import argparse

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            targets_f = sd / "targets.json"
            targets_f.write_text(json.dumps([{"to": "poa1Dest", "amount": "10"}]), encoding="utf-8")
            bids_f = sd / "bids.json"
            bids_f.write_text(json.dumps([{"wallet": "k01", "auction": "auc1", "amount": "100"}]), encoding="utf-8")
            wallet = {"address": "poa1Src", "privkey": "0" * 64}

            with mock.patch.dict(poa_batch.os.environ, {"POA_DOMAINS_HOME": str(sd)}), \
                 mock.patch.object(poa_batch, "load_wallet", return_value=("k01", wallet)), \
                 mock.patch.object(poa_batch, "resolve_address_or_alias", return_value=("poa1Dest", "dest")), \
                 mock.patch.object(poa_batch, "fetch_transfer_context", return_value={"next_nonce": 1, "parents": [], "cutoff": 0}), \
                 mock.patch.object(poa_batch, "fetch_escrow_capabilities", return_value={"enabled": True, "paused": False, "held": False, "registryId": "r"}), \
                 mock.patch.object(poa_batch, "_authorize_batch_run", return_value=(True, "OK", "ok", False)), \
                 mock.patch.object(poa_batch, "_broadcast_with_nonce_heal") as m_bcast, \
                 mock.patch.object(poa_batch, "_submit_escrow_with_retry") as m_bid:
                # Pause stops split cleanly before any transfer
                poa_jobs.set_job_control("pause", reason="test", state_dir=sd)
                rc_sp = poa_batch.cmd_split(
                    argparse.Namespace(
                        from_wallet="k01",
                        targets_file=str(targets_f),
                        max_poa="20",
                        state_file=str(sd / "sp.json"),
                        dry_run=False,
                        confirm="pdt1_mock",
                        resume_job=None,
                        notify=False,
                    )
                )
                self.assertEqual(rc_sp, 0)
                m_bcast.assert_not_called()
                self.assertEqual(poa_jobs.read_job_control(sd)["action"], "pause")

                # Stop exits bid-many cleanly before any bid and clears control flag
                poa_jobs.set_job_control("stop", reason="test", state_dir=sd)
                rc_bd = poa_batch.cmd_bid_many(
                    argparse.Namespace(
                        bids_file=str(bids_f),
                        max_poa="200",
                        state_file=str(sd / "bd.json"),
                        wait_hold=60,
                        dry_run=False,
                        confirm="pdt1_mock",
                        resume_job=None,
                        notify=False,
                    )
                )
                self.assertEqual(rc_bd, 0)
                m_bid.assert_not_called()
                self.assertEqual(poa_jobs.read_job_control(sd)["action"], "run")

    def test_escrow_cmd_no_stage_skips_pending_actions(self) -> None:
        import argparse
        import contextlib
        import io
        import poa_domains_cli

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            wallet = {"address": "poa1Src", "privkey": "0" * 64}
            ec = {"enabled": True, "paused": False, "held": False, "registryId": "reg1", "address": "poa1Esc"}
            with mock.patch.dict(poa_batch.os.environ, {"POA_DOMAINS_HOME": str(sd)}), \
                 mock.patch.object(poa_domains_cli, "load_wallet", return_value=("k22", wallet)), \
                 mock.patch.object(poa_domains_cli, "fetch_escrow_capabilities", return_value=ec), \
                 mock.patch.object(poa_domains_cli, "require_escrow_ready", return_value=None):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = poa_domains_cli.cmd_escrow_cmd(
                        argparse.Namespace(
                            wallet="k22",
                            action="list",
                            params_json=json.dumps({"name": "foggybract", "price": "145.200001"}),
                            idempotency_key=None,
                            wait_hold=0,
                            dry_run=True,
                            no_stage=True,
                            confirm=None,
                            notify=False,
                        )
                    )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["confirm_token"].startswith("pdt1_"))
            self.assertEqual(poa_confirm.list_pending_actions(state_dir=sd), [])

    def test_reconcile_orders_site_check_and_new_inline_handlers(self) -> None:
        import argparse
        import contextlib
        import io
        import poa_domains_cli

        self.assertIn("reconcile-orders", poa_notify.INLINE_PRESETS)
        self.assertIn("needs-direction", poa_notify.INLINE_PRESETS)
        for key in ("reconcile-orders", "needs-direction"):
            for row in poa_notify.INLINE_PRESETS[key]:
                for btn in row:
                    self.assertTrue(btn["callback_data"].startswith("pda:"))
                    self.assertLessEqual(len(btn["callback_data"].encode("utf-8")), 64)

        with tempfile.TemporaryDirectory() as td:
            pend_p = Path(td) / "sell_pending.json"
            pend_p.write_text(
                json.dumps({
                    "abcs": {"stage": "1b", "seller": "k05", "buyer": "k21", "price": "115"},
                    "need": {"stage": "1b", "seller": "k05", "buyer": "k21", "price": "115"},
                    "done": {"stage": "1b", "seller": "k05", "buyer": "k21", "price": "115"},
                    "open1": {"stage": 1, "seller": "k05", "price": "115"},
                }),
                encoding="utf-8",
            )
            fake_ec = {"enabled": True, "held": True, "holdReason": "Upstream explorer flap", "instantSettlement": True}
            fake_closed = {
                "items": [
                    {"id": "a" * 64, "name": "abcs", "kind": "fixed", "status": "SETTLING", "settlement": "PAYING", "autoSettle": True, "closes": 100000},
                    {"id": "b" * 64, "name": "need", "kind": "fixed", "status": "SETTLING", "settlement": "TITLE_PENDING", "autoSettle": False, "closes": 101000},
                    {"id": "c" * 64, "name": "done", "kind": "fixed", "status": "COMPLETE", "settlement": "COMPLETE", "autoSettle": True, "closes": 102000},
                    {"id": "d" * 64, "name": "auc1", "kind": "auction", "status": "SETTLING", "settlement": "PAYING", "autoSettle": True, "closes": 90000},
                ],
                "counts": {"closed": 4},
                "nextCursor": None,
            }

            def _fake_rest(method, path, query=None, **kw):
                if path == "/v1/escrow/market":
                    nm = (query or {}).get("name")
                    if nm:
                        hits = [it for it in fake_closed["items"] if it["name"] == nm]
                        return 200, {"items": hits, "counts": {"closed": 3}, "nextCursor": None}
                    return 200, fake_closed
                if path == "/v1/escrow/account":
                    return 200, {"available": "17.952500"}
                return 200, {"ok": True}

            buf = io.StringIO()
            with mock.patch.object(poa_domains_cli, "fetch_escrow_capabilities", return_value=fake_ec), \
                 mock.patch.object(poa_domains_cli, "rest_request", side_effect=_fake_rest), \
                 mock.patch.object(poa_domains_cli, "load_wallet", return_value=("k21", {"address": "poa1k21", "privkey": "0" * 64})), \
                 mock.patch.object(poa_domains_cli, "fetch_escrow_summary", return_value={"ok": True, "available_poa": "17.952500", "available_micros": 17_952_500}), \
                 mock.patch.object(poa_domains_cli, "fetch_address_state", return_value={"ok": True, "effective_spendable_poa": "54998.375717", "effective_spendable_micros": 54_998_375_717}), \
                 contextlib.redirect_stdout(buf):
                rc = poa_domains_cli.cmd_reconcile_orders(
                    argparse.Namespace(names=None, pending_file=str(pend_p), limit_pages=5, save_ids=True, card=False, notify=False)
                )
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["settling_auto_count"], 1)
            self.assertEqual(rep["needs_manual_settle_count"], 1)
            self.assertEqual(rep["complete_count"], 1)
            self.assertEqual(rep["unbought_count"], 1)
            self.assertEqual(rep["ids_saved"], 3)
            self.assertEqual(rep["needs_escrow_deposit"], ["k21"])
            self.assertTrue(any("needs escrow deposit, NOT transfer!" in s for s in rep["shortfalls"]))
            updated = json.loads(pend_p.read_text(encoding="utf-8"))
            self.assertEqual(updated["abcs"]["id"], "a" * 64)
            self.assertEqual(updated["abcs"]["settlement"], "PAYING")

            # Also verify full closed-feed scan counts whole-site auction + fixed settling queue
            with mock.patch.object(poa_domains_cli, "rest_request", side_effect=_fake_rest):
                _, _, qcounts = poa_domains_cli._fetch_closed_market_by_name(None, limit_pages=2)
            self.assertEqual(qcounts["_site_settling_auction"], 1)
            self.assertEqual(qcounts["_site_settling_fixed"], 2)
            self.assertEqual(qcounts["_site_settling_total"], 3)
            self.assertEqual(qcounts["_site_oldest_settling_ms"], 90000)

            buf_sc = io.StringIO()
            with mock.patch.object(poa_domains_cli, "rest_request", return_value=(200, {"held": False, "instantSettlement": True, "counts": {"live": 1, "queued": 2, "fixed": 3, "closed": 4}})), \
                 mock.patch.object(poa_domains_cli, "mcp_call", return_value={"ok": True, "data": {}}), \
                 contextlib.redirect_stdout(buf_sc):
                rc_sc = poa_domains_cli.cmd_site_check(argparse.Namespace(name="abcs", card=False, notify=False))
            self.assertEqual(rc_sc, 0)
            sc_out = json.loads(buf_sc.getvalue())
            self.assertEqual(sc_out["ok_count"], sc_out["total"])

        import poa_inline_worker

        with mock.patch.object(poa_domains_cli, "cmd_reconcile_orders", side_effect=lambda ns: print("RECONCILE_OK") or 0), \
             mock.patch.object(poa_domains_cli, "cmd_site_check", side_effect=lambda ns: print("SITE_OK") or 0):
            r_rec = poa_inline_worker.execute_pda_action("pda:reconcile")
            r_sc = poa_inline_worker.execute_pda_action("pda:site_check")
        self.assertTrue(r_rec["ok"] and "RECONCILE_OK" in r_rec["text"])
        self.assertTrue(r_sc["ok"] and "SITE_OK" in r_sc["text"])

    def test_inline_plugin_survives_poisoned_sys_modules_and_pythonpath(self) -> None:
        import os
        import subprocess
        import types

        mod = _load_inline_plugin()
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as fake_dir:
            fake_bin = Path(fake_dir) / "poaswap-agent" / "bin"
            fake_bin.mkdir(parents=True)
            (fake_bin / "poa_confirm.py").write_text("# colliding sibling stub without public_confirm_fields\n", encoding="utf-8")
            stub_mod = types.ModuleType("poa_confirm")
            stub_mod.__file__ = str(fake_bin / "poa_confirm.py")
            with mock.patch.dict(sys.modules, {"poa_confirm": stub_mod}), \
                 mock.patch.dict(os.environ, {"PYTHONPATH": str(fake_bin)}), \
                 mock.patch.object(mod.sys, "path", [str(fake_bin)] + list(sys.path)):
                res = mod._execute_pda_action("pda:status", state_dir=Path(td))
            self.assertTrue(res["ok"], f"Unexpected inline failure: {res}")
            self.assertIn("Updated", res["text"])
            self.assertNotIn("public_confirm_fields", res["text"])

            # Non-zero worker exit returns friendly plain-English text + clickable buttons (no raw traceback)
            fake_fail = subprocess.CompletedProcess(
                args=["python"],
                returncode=1,
                stdout="",
                stderr="ImportError: cannot import name 'public_confirm_fields' from 'poa_confirm'",
            )
            with mock.patch.object(mod.subprocess, "run", return_value=fake_fail):
                r_err = mod._execute_pda_action("pda:status", state_dir=Path(td))
            self.assertFalse(r_err["ok"])
            self.assertNotIn("ImportError", r_err["text"])
            self.assertNotIn("public_confirm_fields", r_err["text"])
            self.assertIn("no POA was moved", r_err["text"])
            cbs = [b["callback_data"] for row in r_err["inline_rows"] for b in row]
            self.assertIn("pda:status", cbs)

    def test_inline_worker_error_translation_and_watchdog_sync_sha(self) -> None:
        import poa_inline_worker
        import poa_watchdog

        self.assertIn("registry update", poa_inline_worker._friendly_inline_error("ESCROW_PROTOCOL_CHANGED"))
        self.assertIn("intent ID and transaction ID", poa_inline_worker._friendly_inline_error("ESCROW_SCHEMA_PRECHECK(detect): missing=['txid']"))
        self.assertIn("version mismatch", poa_inline_worker._friendly_inline_error("ImportError: cannot import name 'public_confirm_fields'"))
        self.assertIn("already has an active listing", poa_inline_worker._friendly_inline_error("ESCROW_TITLE_RESERVED"))

        stale = poa_watchdog.build_banner_sections({
            "escrow": {"state": "live"},
            "repo_sha": "abc1234",
            "current_sync_detail": "Agent tools up to date (2773f99)",
        })
        self.assertEqual(stale["sync"]["detail"], "Agent tools up to date (abc1234)")

        rollback = poa_watchdog.build_banner_sections({
            "escrow": {"state": "live"},
            "repo_sha": "abc1234",
            "current_sync_detail": "Skipped broken update — stayed on previous version",
        })
        self.assertNotIn("sync", rollback)

    def test_button_only_confirm_redacts_token_when_staged(self):
        import os
        import poa_confirm
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            tok = {"confirm_token": "pdt1_" + "a" * 32}
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("POA_REQUIRE_BUTTON_CONFIRM", None)
                self.assertEqual(poa_confirm.public_confirm_fields(tok, staged=True, state_dir=sd), tok)
                (sd / "require_button_confirm").write_text("1\n", encoding="utf-8")
                red = poa_confirm.public_confirm_fields(tok, staged=True, state_dir=sd)
                self.assertNotIn("confirm_token", red)
                self.assertEqual(red["confirm_token_redacted"], "staged_for_telegram_button")
                self.assertEqual(poa_confirm.public_confirm_fields(tok, staged=False, state_dir=sd), tok)
                with mock.patch.dict(os.environ, {"POA_REQUIRE_BUTTON_CONFIRM": "0"}):
                    self.assertEqual(poa_confirm.public_confirm_fields(tok, staged=True, state_dir=sd), tok)
            with mock.patch.dict(os.environ, {"POA_REQUIRE_BUTTON_CONFIRM": "1"}):
                red2 = poa_confirm.public_confirm_fields(tok, staged=True, state_dir=sd)
                self.assertNotIn("confirm_token", red2)

    def test_strict_isolation_and_parent_skills_sync(self):
        import poa_self_update

        # Ensure poa-domains runtime files do NOT read ~/.poaswap/ wallets or scratch files
        for rel in ("bin/poa_domains_cli.py", "bin/poa_market_ops.py", "bin/poa_jobs.py"):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(".poaswap", txt, f"Cross-agent .poaswap leak in {rel}")
            self.assertNotIn("profiles\" / \"poaswap", txt, f"Cross-agent poaswap profile leak in {rel}")
            self.assertNotIn("include_poaswap", txt, f"Cross-agent include_poaswap flag left in {rel}")

        # Verify sync_skills_from_parent_repo copies .md skills cleanly with LF endings
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td) / "state"
            fake_root = Path(td) / "repo"
            (sd / "upstream" / "poa-domains" / "skills" / "demo-skill").mkdir(parents=True)
            (sd / "upstream" / "poa-domains" / "skills" / "demo-skill" / "SKILL.md").write_bytes(b"# Demo\r\nOK\r\n")
            (fake_root / "skills").mkdir(parents=True)
            with mock.patch.object(poa_self_update, "REPO_ROOT", fake_root):
                res = poa_self_update.sync_skills_from_parent_repo(state_dir=sd)
            self.assertTrue(res["ok"])
            self.assertEqual(res["synced_files"], 1)
            self.assertEqual((fake_root / "skills" / "demo-skill" / "SKILL.md").read_bytes(), b"# Demo\nOK\n")


if __name__ == "__main__":
    unittest.main()
