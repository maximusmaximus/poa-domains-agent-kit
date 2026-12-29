#!/usr/bin/env python3
"""Unit tests for escrow protocol pin-drift detection and fast-fail hold guards."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))

import poa_batch
import poa_domains_cli
import poa_http
import poa_keys
import poa_self_update
import poa_tx_guard
import poa_watchdog

ENGINE_OK = "6992fface6e69968c645f79f27ee5e3ff8e39c6a93b6d0820b22ebe83d4f4895"
ENGINE_NEW = "72a0c8a700000000000000000000000000000000000000000000000000001234"
PARAMS_OLD = "e9b57077d47a31d8aac22c5248ae3fbf7d388871ae51781198995ccbfea862d6"
PARAMS_NEW = "21c8f4752210a7a48c79d1d655514ca66b85c1323827219f6bbe240befb2316e"


def _write_wrangler(mirror: Path, engine: str, params: str) -> None:
    (mirror / "wrangler.jsonc").write_text(
        json.dumps(
            {
                "vars": {
                    "POA_ESCROW_ENGINE_SHA256": engine,
                    "POA_ESCROW_PARAMS_SHA256": params,
                }
            }
        ),
        encoding="utf-8",
    )


class TestEscrowPinDriftDetection(unittest.TestCase):
    def test_read_pins_wrangler_and_ts_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = Path(td)
            self.assertIsNone(poa_tx_guard.read_upstream_escrow_pins(mirror_dir=m)["source"])

            cf = m / "cloudflare"
            cf.mkdir()
            (cf / "escrow-network.ts").write_text(
                f'export const MAINNET_ENGINE_SHA256 = "{ENGINE_OK}";\n'
                f'export const MAINNET_PARAMS_SHA256 = "{PARAMS_OLD}";\n',
                encoding="utf-8",
            )
            p_ts = poa_tx_guard.read_upstream_escrow_pins(mirror_dir=m)
            self.assertEqual(p_ts["source"], "cloudflare/escrow-network.ts")
            self.assertEqual(p_ts["engine"], ENGINE_OK)
            self.assertEqual(p_ts["params"], PARAMS_OLD)

            _write_wrangler(m, ENGINE_OK, PARAMS_NEW)
            p_wr = poa_tx_guard.read_upstream_escrow_pins(mirror_dir=m)
            self.assertEqual(p_wr["source"], "wrangler.jsonc")
            self.assertEqual(p_wr["params"], PARAMS_NEW)

    def test_params_mismatch_detected_with_short_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = Path(td)
            _write_wrangler(m, ENGINE_OK, PARAMS_OLD)
            ec = {
                "enabled": True,
                "paused": False,
                "held": True,
                "holdReason": "Network freshness or verification is held. Network protocol pins do not match. Payments stay held.",
                "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
            }
            facts = {"engine_sha256": ENGINE_OK, "params_sha256": PARAMS_NEW}
            with mock.patch.object(poa_tx_guard, "fetch_live_network_facts", return_value=(200, facts, "https://minepoa.com/api/network-facts")):
                d = poa_tx_guard.inspect_escrow_pin_drift(ec=ec, mirror_dir=m)
            self.assertTrue(d["drifted"])
            self.assertTrue(d["server_reported"])
            self.assertTrue(d["mirror_vs_node_drift"])
            self.assertFalse(d["mirror_stale_only"])
            self.assertEqual(d["code"], "ESCROW_PROTOCOL_CHANGED")
            self.assertTrue(d["engine_match"])
            self.assertFalse(d["params_match"])
            self.assertIn("21c8f475", d["detail"])
            self.assertIn("e9b57077", d["detail"])

    def test_engine_mismatch_and_pending_worker_deploy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = Path(td)
            _write_wrangler(m, ENGINE_OK, PARAMS_NEW)
            # Engine mismatch when held without explicit freshness.code
            with mock.patch.object(
                poa_tx_guard,
                "fetch_live_network_facts",
                return_value=(200, {"engine_sha256": ENGINE_NEW, "params_sha256": PARAMS_NEW}, "url"),
            ):
                d_eng = poa_tx_guard.inspect_escrow_pin_drift(
                    ec={"enabled": True, "paused": False, "held": True, "holdReason": "held"},
                    mirror_dir=m,
                )
            self.assertTrue(d_eng["drifted"])
            self.assertFalse(d_eng["engine_match"])
            self.assertEqual(d_eng["code"], "ESCROW_PROTOCOL_CHANGED")

            # Mirror updated to match node, but live Worker still reports ESCROW_PROTOCOL_CHANGED
            with mock.patch.object(
                poa_tx_guard,
                "fetch_live_network_facts",
                return_value=(200, {"engine_sha256": ENGINE_OK, "params_sha256": PARAMS_NEW}, "url"),
            ):
                d_pend = poa_tx_guard.inspect_escrow_pin_drift(
                    ec={
                        "enabled": True,
                        "paused": False,
                        "held": True,
                        "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
                    },
                    mirror_dir=m,
                )
            self.assertTrue(d_pend["drifted"])
            self.assertTrue(d_pend["server_reported"])
            self.assertIn("pending", d_pend["detail"].lower())

    def test_stale_local_mirror_does_not_false_block_healthy_live_worker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = Path(td)
            _write_wrangler(m, ENGINE_OK, PARAMS_OLD)
            ec_live = {"enabled": True, "paused": False, "held": False, "holdReason": None, "freshness": {"held": False, "code": None}}
            facts = {"engine_sha256": ENGINE_OK, "params_sha256": PARAMS_NEW}
            with mock.patch.object(poa_tx_guard, "fetch_live_network_facts", return_value=(200, facts, "url")):
                d = poa_tx_guard.inspect_escrow_pin_drift(ec=ec_live, mirror_dir=m)
            self.assertFalse(d["drifted"])
            self.assertTrue(d["mirror_vs_node_drift"])
            self.assertTrue(d["mirror_stale_only"])
            self.assertIsNone(d["code"])

    def test_extract_retry_after_seconds_origin_busy(self) -> None:
        self.assertEqual(
            poa_tx_guard.extract_retry_after_seconds({"error": "origin busy — retry shortly", "retry_after_seconds": 60}),
            60,
        )
        self.assertEqual(poa_tx_guard.extract_retry_after_seconds({}, headers={"retry-after": "45"}), 45)
        self.assertIsNone(poa_tx_guard.extract_retry_after_seconds({"error": "other"}))


class TestCliAndBatchFastFail(unittest.TestCase):
    def test_format_escrow_state_human_plain_english(self) -> None:
        h, d = poa_http.format_escrow_state_human(
            {
                "enabled": True,
                "paused": False,
                "held": True,
                "holdReason": "Network protocol pins do not match.",
                "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
            }
        )
        self.assertIn("protocol update", h.lower())
        self.assertNotIn("…", d)

        h2, _ = poa_http.format_escrow_state_human(
            {"enabled": True, "paused": False, "held": True, "freshness": {"held": True, "code": "ESCROW_NODE_CHAIN"}}
        )
        self.assertIn("network mismatch", h2.lower())

        h3, _ = poa_http.format_escrow_state_human(
            {"enabled": True, "paused": False, "held": True, "holdReason": "syncing", "freshness": {"held": True, "code": "ESCROW_STALE"}}
        )
        self.assertEqual(h3, "⏳ Checkout on hold")

    def test_require_escrow_ready_fast_fails_even_with_wait_hold(self) -> None:
        ec_drift = {
            "enabled": True,
            "paused": False,
            "held": True,
            "holdReason": "Network protocol pins do not match. Payments stay held.",
            "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
        }
        with mock.patch.object(
            poa_domains_cli,
            "inspect_escrow_pin_drift",
            return_value={"drifted": True, "code": "ESCROW_PROTOCOL_CHANGED", "detail": "params mismatch: node 21c8f475 != pinned e9b57077"},
        ):
            with self.assertRaises(poa_tx_guard.EscrowProtocolDriftError) as ctx:
                poa_domains_cli.require_escrow_ready(ec_drift, allow_transient_hold=True)
            self.assertEqual(ctx.exception.code, "ESCROW_PROTOCOL_CHANGED")
            self.assertIn("21c8f475", str(ctx.exception))

        ec_stale = {
            "enabled": True,
            "paused": False,
            "held": True,
            "holdReason": "freshness hold",
            "freshness": {"held": True, "code": "ESCROW_STALE"},
        }
        # Allowed when --wait-hold > 0
        poa_domains_cli.require_escrow_ready(ec_stale, allow_transient_hold=True)
        # Blocked when --wait-hold == 0
        with self.assertRaises(RuntimeError) as ctx2:
            poa_domains_cli.require_escrow_ready(ec_stale, allow_transient_hold=False)
        self.assertIn("NETWORK_HELD", str(ctx2.exception))

    def test_post_escrow_envelope_stops_attempt_1_on_escrow_held_pin_drift(self) -> None:
        env = {"command": {"expires": 9_999_999_999}}
        held_resp = {"code": "ESCROW_HELD", "accepted": "unknown", "retryable": True}
        ec_drift = {
            "enabled": True,
            "paused": False,
            "held": True,
            "holdReason": "Network protocol pins do not match.",
            "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
        }
        drift_info = {"drifted": True, "code": "ESCROW_PROTOCOL_CHANGED", "detail": "params mismatch"}
        with mock.patch.object(poa_domains_cli, "rest_request", return_value=(503, held_resp)) as m_post, \
             mock.patch.object(poa_domains_cli, "fetch_escrow_capabilities", return_value=ec_drift), \
             mock.patch.object(poa_domains_cli, "inspect_escrow_pin_drift", return_value=drift_info), \
             mock.patch.object(poa_domains_cli.time, "sleep") as m_sleep:
            rc, resp, attempts = poa_domains_cli._post_escrow_envelope("/v1/escrow/command", env, wait_hold_s=600)
        self.assertEqual(rc, 503)
        self.assertEqual(attempts, 1)
        m_post.assert_called_once()
        m_sleep.assert_not_called()
        # Durability fields MUST stay intact while flagging retryable_by_wait=False
        self.assertEqual(resp["code"], "ESCROW_HELD")
        self.assertEqual(resp["accepted"], "unknown")
        self.assertFalse(resp["retryable_by_wait"])
        self.assertEqual(resp["hold_code"], "ESCROW_PROTOCOL_CHANGED")
        self.assertEqual(resp["pin_drift"]["code"], "ESCROW_PROTOCOL_CHANGED")

    def test_post_escrow_envelope_retries_transient_stale_hold(self) -> None:
        env = {"command": {"expires": 9_999_999_999}}
        ec_stale = {"enabled": True, "paused": False, "held": True, "freshness": {"held": True, "code": "ESCROW_STALE"}}
        with mock.patch.object(
            poa_domains_cli,
            "rest_request",
            side_effect=[(503, {"code": "ESCROW_NETWORK_HELD", "accepted": False}), (200, {"ok": True})],
        ) as m_post, \
             mock.patch.object(poa_domains_cli, "fetch_escrow_capabilities", return_value=ec_stale), \
             mock.patch.object(poa_domains_cli.time, "sleep") as m_sleep:
            rc, resp, attempts = poa_domains_cli._post_escrow_envelope("/v1/escrow/command", env, wait_hold_s=60)
        self.assertEqual(rc, 200)
        self.assertEqual(attempts, 2)
        self.assertEqual(m_post.call_count, 2)
        m_sleep.assert_called_once()
        self.assertTrue(resp["ok"])

    def test_batch_wait_and_submit_fast_fail_without_sleeping(self) -> None:
        self.assertFalse(poa_batch._is_retryable_escrow_error(503, {"code": "ESCROW_PROTOCOL_CHANGED", "retryable": True}))
        self.assertFalse(poa_batch._is_retryable_escrow_error(503, {"code": "ESCROW_HELD", "retryable_by_wait": False}))
        self.assertTrue(poa_batch._is_retryable_escrow_error(503, {"code": "ESCROW_NETWORK_HELD", "retryable": True}))

        ec_drift = {
            "enabled": True,
            "paused": False,
            "held": True,
            "registryId": "r1",
            "holdReason": "Network protocol pins do not match.",
            "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
        }
        with mock.patch.object(poa_batch, "fetch_escrow_capabilities", return_value=ec_drift), \
             mock.patch.object(
                 poa_domains_cli,
                 "inspect_escrow_pin_drift",
                 return_value={"drifted": True, "code": "ESCROW_PROTOCOL_CHANGED", "summary": "pin drift", "detail": "params mismatch"},
             ), \
             mock.patch.object(poa_batch.time, "sleep") as m_sleep:
            with self.assertRaises(poa_tx_guard.EscrowProtocolDriftError):
                poa_batch._wait_escrow_live(notify=False, max_wait_s=1800)
            m_sleep.assert_not_called()

        with mock.patch.object(poa_batch, "sign_escrow_command", return_value={"command": {"expires": 9_999_999_999}}), \
             mock.patch.object(
                 poa_batch,
                 "_submit_escrow_inproc",
                 return_value=(503, {"code": "ESCROW_HELD", "accepted": "unknown", "retryable": True}, "eid1"),
             ) as m_sub, \
             mock.patch.object(poa_batch, "fetch_escrow_capabilities", return_value=ec_drift), \
             mock.patch.object(
                 poa_domains_cli,
                 "inspect_escrow_pin_drift",
                 return_value={"drifted": True, "code": "ESCROW_PROTOCOL_CHANGED", "summary": "pin drift", "detail": "params mismatch"},
             ), \
             mock.patch.object(poa_batch.time, "sleep") as m_sleep:
            with self.assertRaises(poa_tx_guard.EscrowProtocolDriftError):
                poa_batch._submit_escrow_with_retry(
                    {"privkey": "dummy"},
                    {"registryId": "r1"},
                    "bid",
                    {"auction": "a1", "amount": "100.000000"},
                    max_attempts=6,
                    wait_hold_s=1800,
                )
            m_sub.assert_called_once()
            m_sleep.assert_not_called()


class TestSelfUpdateAndWatchdogPinDrift(unittest.TestCase):
    def test_self_update_check_flags_pin_drift_without_wasting_inference(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirror = root / "mirror"
            mirror.mkdir()
            _write_wrangler(mirror, ENGINE_OK, PARAMS_OLD)
            sd = root / "state"
            sd.mkdir()
            poa_self_update.save_sync_state(
                {"last_synced_sha": "7fca2efc15a9feb15711408bf720475f7f8f3588", "last_policy_hash": "ph1"},
                state_dir=sd,
            )
            mirror_info = {
                "mirror_dir": str(mirror),
                "head_sha": "7fca2efc15a9feb15711408bf720475f7f8f3588",
                "short_sha": "7fca2ef",
                "head_subject": "PR #301",
            }
            snapshot = {
                "policyHash": "ph1",
                "enabledSigningActions": ["transfer"],
                "escrow": {
                    "enabled": True,
                    "paused": False,
                    "held": True,
                    "holdReason": "Network protocol pins do not match.",
                    "freshness": {"held": True, "code": "ESCROW_PROTOCOL_CHANGED"},
                },
            }
            with mock.patch.object(
                poa_tx_guard,
                "fetch_live_network_facts",
                return_value=(200, {"engine_sha256": ENGINE_OK, "params_sha256": PARAMS_NEW}, "url"),
            ):
                drift = poa_self_update.detect_protocol_drift(mirror_info, snapshot, state_dir=sd)
            self.assertTrue(drift["protocol_pin_drift"])
            self.assertEqual(drift["action_required"], "redeploy_worker_pins")
            self.assertFalse(drift["needs_update"])
            self.assertFalse(drift["pin_drift"]["params_match"])

    def test_watchdog_banner_and_resume_skip_on_pin_drift(self) -> None:
        sections = poa_watchdog.build_banner_sections(
            {
                "escrow": {"state": "held", "hold_streak": 1, "hold_code": "ESCROW_PROTOCOL_CHANGED"},
                "checkpoint": {"verdict": "NOMINAL"},
                "gateway": {"ok": True},
                "disk": {"disk_pct": 20.0},
            }
        )
        self.assertEqual(sections["store"]["severity"], 3)
        self.assertIn("registry update needed", sections["store"]["headline"].lower())

        with mock.patch.object(poa_watchdog, "resume_interrupted_jobs") as m_res:
            out = poa_watchdog.check_resume_queue(
                {}, escrow={"state": "held", "hold_code": "ESCROW_PROTOCOL_CHANGED"}
            )
        self.assertTrue(out["skipped"])
        m_res.assert_not_called()


class TestBadNonceSelfHealParity(unittest.TestCase):
    def test_extract_bad_nonce_expected_json_and_regex_fallback(self) -> None:
        self.assertEqual(
            poa_batch._extract_bad_nonce_expected({"error": "bad nonce 64 (expected 65)", "next_nonce": 65}),
            65,
        )
        self.assertEqual(poa_batch._extract_bad_nonce_expected({"error": "bad nonce 64 (expected 69)"}), 69)
        self.assertEqual(poa_tx_guard.extract_bad_nonce_expected({"message": "expected nonce 14"}), 14)
        self.assertIsNone(poa_batch._extract_bad_nonce_expected({"error": "insufficient funds", "next_nonce": 7}))

    def test_single_transfer_nonce_heal_and_guards(self) -> None:
        wallet = {"address": "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ", "privkey": "dummy"}
        seen = []

        def fake_sign(pk, *, to_address, amount_poa, nonce, ts, parents, memo):
            seen.append((nonce, ts))
            return {"from": wallet["address"], "nonce": nonce, "ts": ts}, f"{nonce:064x}"

        with mock.patch.object(poa_keys, "sign_native_transfer", side_effect=fake_sign), \
             mock.patch.object(
                 poa_keys,
                 "broadcast_native_transfer",
                 side_effect=[
                     {"ok": False, "status": "REJECTED", "response": {"error": "bad nonce 64 (expected 65)"}},
                     {"ok": True, "status": "SUBMITTED"},
                 ],
             ):
            res, txid, used = poa_keys.broadcast_transfer_with_nonce_heal(
                wallet,
                "k01",
                to_address="poa184PHJ2A3p",
                amount_poa="10.000000",
                memo="",
                nonce=64,
                cutoff=1000,
                parents=["a" * 64],
            )
        self.assertTrue(res["ok"])
        self.assertEqual(used, 65)
        self.assertEqual(res["nonce_healed_from"], 64)
        self.assertEqual(seen[0][0], 64)
        self.assertEqual(seen[1][0], 65)
        self.assertGreater(seen[1][1], seen[0][1])

        # Never retries on BROADCAST_UNKNOWN
        with mock.patch.object(poa_keys, "sign_native_transfer", side_effect=fake_sign), \
             mock.patch.object(
                 poa_keys,
                 "broadcast_native_transfer",
                 return_value={"ok": False, "status": "UNKNOWN", "state": poa_tx_guard.STATE_BROADCAST_UNKNOWN},
             ) as m_bc:
            res_u, _, used_u = poa_keys.broadcast_transfer_with_nonce_heal(
                wallet,
                "k01",
                to_address="poa184PHJ2A3p",
                amount_poa="10.000000",
                memo="",
                nonce=65,
                cutoff=1000,
                parents=["a" * 64],
            )
        self.assertEqual(res_u["status"], "UNKNOWN")
        self.assertEqual(used_u, 65)
        m_bc.assert_called_once()

        # Refuses step-down when a recent non-rejected local journal tx holds the expected nonce
        with mock.patch.object(poa_keys, "sign_native_transfer", side_effect=fake_sign), \
             mock.patch.object(poa_keys, "has_recent_local_nonce", return_value=True), \
             mock.patch.object(
                 poa_keys,
                 "broadcast_native_transfer",
                 return_value={"ok": False, "status": "REJECTED", "response": {"error": "bad nonce 65 (expected 64)", "next_nonce": 64}},
             ) as m_bc2:
            res_sd, _, used_sd = poa_keys.broadcast_transfer_with_nonce_heal(
                wallet,
                "k01",
                to_address="poa184PHJ2A3p",
                amount_poa="10.000000",
                memo="",
                nonce=65,
                cutoff=1000,
                parents=["a" * 64],
            )
        self.assertFalse(res_sd["ok"])
        self.assertEqual(used_sd, 65)
        m_bc2.assert_called_once()


if __name__ == "__main__":
    unittest.main()
