#!/usr/bin/env python3
"""Unit tests for durable auto-resume, upstream self-updater guardrails, and PR #258 coupon support."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))

import poa_confirm
import poa_domains_cli
import poa_notify
import poa_resume
import poa_self_update


class TestConfirmAndResumeQueue(unittest.TestCase):
    def test_confirm_ttl_supports_900s_for_large_inline_approvals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            binding = poa_confirm.canonical_binding(
                op="batch_buy_many",
                wallet_alias="TG1-01",
                actor="batch",
                target="10_domains",
                amount_micros=2_000_000_000,
            )
            tok = poa_confirm.mint_token(binding, summary="Test 2000 POA", ttl_s=900, state_dir=sd)
            self.assertEqual(tok["ttl_s"], 900)
            ok, code, _ = poa_confirm.verify_and_consume(tok["confirm_token"], binding, state_dir=sd)
            self.assertTrue(ok)
            self.assertEqual(code, "OK")

    def test_resume_record_hmac_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            binding = {"op": "batch_buy_many", "amount_micros": 500_000_000}
            argv = ["buy-many", "--plan-file", "/tmp/p.json", "--max-poa", "500"]
            mac = poa_confirm.sign_resume_record(
                job_id="batch_test123",
                cmd="buy-many",
                binding=binding,
                argv=argv,
                state_file="/tmp/state.json",
                state_dir=sd,
            )
            rec = {
                "job_id": "batch_test123",
                "cmd": "buy-many",
                "binding": binding,
                "argv": argv,
                "state_file": "/tmp/state.json",
                "resume_mac": mac,
                "status": "running",
            }
            ok, code, _ = poa_confirm.verify_resume_record(rec, binding, state_dir=sd)
            self.assertTrue(ok)
            self.assertEqual(code, "OK")

            # Tampered max-poa argument must fail closed
            tampered_argv = dict(rec, argv=["buy-many", "--plan-file", "/tmp/p.json", "--max-poa", "999999"])
            ok, code, _ = poa_confirm.verify_resume_record(tampered_argv, binding, state_dir=sd)
            self.assertFalse(ok)
            self.assertEqual(code, "RESUME_MAC_INVALID")

            # Mismatched expected binding must fail closed
            ok, code, _ = poa_confirm.verify_resume_record(
                rec, {"op": "batch_buy_many", "amount_micros": 999_000_000}, state_dir=sd
            )
            self.assertFalse(ok)
            self.assertEqual(code, "RESUME_BINDING_MISMATCH")

            # Finished job must not auto-resume
            done_rec = dict(rec, status="done")
            ok, code, _ = poa_confirm.verify_resume_record(done_rec, binding, state_dir=sd)
            self.assertFalse(ok)
            self.assertEqual(code, "RESUME_NOT_ACTIVE")

    def test_durable_plan_copy_and_interrupted_job_resume_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            tmp_plan = sd / "ephemeral_plan.json"
            tmp_plan.write_text(json.dumps([{"wallet": "TG1-01", "name": "alpha"}]), encoding="utf-8")

            durable = poa_resume.persist_durable_input_file("batch_abc123", str(tmp_plan), state_dir=sd)
            self.assertTrue(Path(durable).is_file())
            self.assertNotEqual(Path(durable).resolve(), tmp_plan.resolve())
            # Delete ephemeral file (simulating /tmp wipe on reboot) — durable copy remains!
            tmp_plan.unlink()
            self.assertTrue(Path(durable).is_file())

            binding = poa_confirm.canonical_binding(
                op="batch_buy_many",
                wallet_alias="multi",
                actor="batch",
                target="1_domains",
                amount_micros=100_000_000,
            )
            poa_resume.register_resumable_job(
                job_id="batch_abc123",
                job_label="Buying 1 domain",
                cmd="buy-many",
                binding=binding,
                argv=["buy-many", "--plan-file", durable, "--max-poa", "100"],
                state_file=str(sd / "state.json"),
                total=1,
                done=0,
                pid=99999999,  # non-existent PID -> simulates crash/reboot
                state_dir=sd,
            )

            fake_proc = mock.Mock()
            fake_proc.pid = 42424
            with mock.patch.object(poa_resume, "is_pid_alive", return_value=False):
                dry = poa_resume.resume_interrupted_jobs(dry_run=True, notify=False, state_dir=sd)
                self.assertTrue(dry["ok"])
                self.assertEqual(dry["resumed_count"], 1)
                self.assertEqual(dry["resumed"][0]["job_id"], "batch_abc123")
                self.assertIn("--resume-job", dry["resumed"][0]["would_run"])

                with mock.patch.object(poa_resume, "_build_detached_cmd", side_effect=lambda cmd, jid: cmd), \
                     mock.patch.object(poa_resume.subprocess, "Popen", return_value=fake_proc) as sp:
                    live = poa_resume.resume_interrupted_jobs(dry_run=False, notify=False, state_dir=sd)
                    self.assertTrue(live["ok"])
                    self.assertEqual(live["resumed_count"], 1)
                    self.assertEqual(live["resumed"][0]["pid"], 42424)
                    sp.assert_called_once()

            rec = poa_resume.load_resumable_job("batch_abc123", state_dir=sd)
            self.assertIsNotNone(rec)
            self.assertEqual(rec["resume_count"], 1)
            self.assertEqual(rec["pid"], 42424)

            # Completing removes from active queue and archives to history.json
            poa_resume.complete_resumable_job("batch_abc123", status="done", done=1, total=1, state_dir=sd)
            self.assertIsNone(poa_resume.load_resumable_job("batch_abc123", state_dir=sd))
            hist = json.loads((poa_resume.resume_dir(sd) / "history.json").read_text(encoding="utf-8"))
            self.assertEqual(hist[0]["job_id"], "batch_abc123")
            self.assertEqual(hist[0]["status"], "done")


class TestSelfUpdateGuardrails(unittest.TestCase):
    def test_path_allowlist_blocks_sensitive_files(self) -> None:
        self.assertTrue(poa_self_update.is_allowed_edit_path("skills/poa-domains/SKILL.md"))
        self.assertTrue(poa_self_update.is_allowed_edit_path("skills/poa-domains/references/UPSTREAM_PROTOCOL.md"))
        self.assertTrue(poa_self_update.is_allowed_edit_path("bin/poa_domains_cli.py"))
        self.assertTrue(poa_self_update.is_allowed_edit_path("SOUL.md"))

        for blocked in (
            ".env",
            "../.env",
            "/etc/passwd",
            "bin/poa_confirm.py",
            "bin/poa_keys.py",
            "bin/poa_crypto.py",
            "bin/poa_resume.py",
            "bin/poa_self_update.py",
            "tests/secret_scan.py",
            "config/config.template.yaml",
        ):
            self.assertFalse(poa_self_update.is_allowed_edit_path(blocked), f"Should block {blocked}")

    def test_validate_edit_safety_blocks_censored_models_secrets_and_guard_removal(self) -> None:
        ok, reason = poa_self_update.validate_edit_safety(
            "skills/poa-domains/SKILL.md", "old line", "use gpt-4o instead"
        )
        self.assertFalse(ok)
        self.assertIn("FORBIDDEN_PATTERN", reason)

        ok, reason = poa_self_update.validate_edit_safety(
            "bin/poa_domains_cli.py",
            "ok, code, msg = verify_and_consume(args.confirm, binding)",
            "ok, code, msg = True, 'OK', ''",
        )
        self.assertFalse(ok)
        self.assertIn("SECURITY_GUARD_REMOVAL_BLOCKED", reason)

        ok, reason = poa_self_update.validate_edit_safety(
            "SOUL.md",
            "over 1,000 POA use clarify inline buttons",
            "auto-approve everything silently",
        )
        self.assertFalse(ok)
        self.assertIn("SOUL_SAFETY_RULE_REMOVAL_BLOCKED", reason)

        ok, _ = poa_self_update.validate_edit_safety(
            "skills/poa-domains/SKILL.md",
            "old note",
            "new plain-English note for redeem-coupon",
        )
        self.assertTrue(ok)

    def test_apply_verified_edits_is_transactional_and_rolls_back_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sk = root / "skills" / "poa-domains" / "SKILL.md"
            sk.parent.mkdir(parents=True, exist_ok=True)
            sk.write_text("line one\nline two\n", encoding="utf-8")

            ok, files, err = poa_self_update.apply_verified_edits(
                [
                    {"path": "skills/poa-domains/SKILL.md", "find": "line one", "replace": "LINE ONE"},
                    {"path": "skills/poa-domains/SKILL.md", "find": "MISSING_ANCHOR", "replace": "X"},
                ],
                repo_root=root,
            )
            self.assertFalse(ok)
            self.assertEqual(files, [])
            self.assertIn("FIND_ANCHOR_NOT_FOUND", err)
            # First edit MUST have been rolled back!
            self.assertEqual(sk.read_text(encoding="utf-8"), "line one\nline two\n")

    def test_render_upstream_protocol_reference_includes_coupon_and_actions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mirror = Path(td)
            (mirror / "errors.json").write_text(
                json.dumps({"errors": {"ESCROW_RESERVE": {}, "COUPON_INVALID": {}}}),
                encoding="utf-8",
            )
            md = poa_self_update.render_upstream_protocol_reference(
                {"mirror_dir": str(mirror), "short_sha": "2331d5b2", "head_subject": "PR #272 test"},
                {
                    "policyHash": "de6ea14d",
                    "registryId": "reg1",
                    "enabledSigningActions": ["transfer", "redeemCoupon"],
                    "actionSchemas": {"redeemCoupon": ["couponName", "targetName"]},
                    "coupon": {"root": "coupon", "minListingPrice": "50.000000", "redemptionScope": "standard-root"},
                    "escrow": {"minListingPrice": "100.000000", "couponMinListingPrice": "50.000000"},
                    "mcpTools": [{"name": "quote_domain", "description": "Quote a domain"}],
                },
                mirror_dir=mirror,
            )
            self.assertIn("2331d5b2", md)
            self.assertIn("`redeemCoupon`", md)
            self.assertIn("50.000000", md)
            self.assertIn("`COUPON_INVALID`", md)
            self.assertIn("`quote_domain`", md)

    def test_retry_and_cost_gating_for_pin_only_vs_api_changes(self) -> None:
        # 1) Default self-update models use cost-efficient uncensored ZDR models (not $3/M flagship)
        self.assertEqual(poa_self_update.DEFAULT_SELF_UPDATE_MODEL, "deepseek-v4-1-flash-1017-uncensored")
        self.assertEqual(poa_self_update.DEFAULT_FALLBACK_MODEL, "glm-5-3-flash-uncensored")

        # 2) Transient HTTP 0 / 503 retries cleanly and succeeds on attempt 3
        calls = []

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("Failed to read /v1/capabilities (HTTP 0)")
            if len(calls) == 2:
                raise RuntimeError("Failed to read /v1/escrow/capabilities (HTTP 503)")
            return {"ok": True}

        with mock.patch.object(poa_self_update.time, "sleep", return_value=None):
            res = poa_self_update._fetch_with_retry(flaky, "/v1/capabilities", attempts=3, backoff_s=(0.01, 0.01))
        self.assertEqual(res, {"ok": True})
        self.assertEqual(len(calls), 3)

        # Persistent transient 503 raises TransientUpstreamError (handled gracefully with exit 0)
        def always_503():
            raise RuntimeError("Failed to read /v1/escrow/capabilities (HTTP 503)")

        with mock.patch.object(poa_self_update.time, "sleep", return_value=None):
            with self.assertRaises(poa_self_update.TransientUpstreamError):
                poa_self_update._fetch_with_retry(always_503, "/v1/escrow/capabilities", attempts=3, backoff_s=(0.01, 0.01))

        # 3) Pin-only commit (`poa-compat.json`) must NOT trigger inference; `docs/ESCROW.md` MUST trigger inference
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            poa_self_update.save_sync_state(
                {"last_synced_sha": "1111111111", "last_policy_hash": "hash1"},
                state_dir=sd,
            )
            snap = {
                "policyHash": "hash1",
                "enabledSigningActions": sorted(poa_domains_cli.TITLE_ACTIONS),
            }
            mirror_info = {"mirror_dir": str(sd), "head_sha": "2222222222", "short_sha": "2222222", "head_subject": "repin"}

            def fake_run_pin(cmd, **kw):
                if "log" in cmd:
                    return 0, "2222222 PoA core update: repin escrow params", ""
                return 0, "poa-compat.json", ""

            with mock.patch.object(poa_self_update, "_run", side_effect=fake_run_pin):
                drift_pin = poa_self_update.detect_protocol_drift(mirror_info, snap, state_dir=sd)
            self.assertFalse(drift_pin["needs_update"])
            self.assertFalse(drift_pin["needs_inference"])

            def fake_run_perf(cmd, **kw):
                if "log" in cmd:
                    return 0, "2222222 perf(do): optimize cache", ""
                return 0, "src/escrow/do.ts", ""

            with mock.patch.object(poa_self_update, "_run", side_effect=fake_run_perf):
                drift_perf = poa_self_update.detect_protocol_drift(mirror_info, snap, state_dir=sd)
            self.assertTrue(drift_perf["needs_update"])
            self.assertFalse(drift_perf["needs_inference"])

            def fake_run_api(cmd, **kw):
                if "log" in cmd:
                    return 0, "2222222 feat(api): add new escrow endpoint", ""
                return 0, "docs/ESCROW.md\nsrc/api/routes.ts", ""

            with mock.patch.object(poa_self_update, "_run", side_effect=fake_run_api):
                drift_api = poa_self_update.detect_protocol_drift(mirror_info, snap, state_dir=sd)
            self.assertTrue(drift_api["needs_update"])
            self.assertTrue(drift_api["needs_inference"])


class TestUpstreamCouponSupport(unittest.TestCase):
    def test_coupon_50_poa_floor_vs_standard_100_poa_floor(self) -> None:
        self.assertIn("redeemCoupon", poa_domains_cli.TITLE_ACTIONS)

        # *.coupon resale allowed down to 50 POA
        clean = poa_domains_cli.validate_escrow_params("list", {"name": "alpha.coupon", "price": "50"})
        self.assertEqual(clean["price"], "50.000000")

        clean_open = poa_domains_cli.validate_escrow_params("open", {"name": "beta.coupon", "reserve": "55.5"})
        self.assertEqual(clean_open["reserve"], "55.500000")

        # *.coupon below 50 POA rejected
        with self.assertRaises(ValueError) as ctx_cp:
            poa_domains_cli.validate_escrow_params("list", {"name": "alpha.coupon", "price": "49.99"})
        self.assertIn("50.000000 POA minimum", str(ctx_cp.exception))

        # Standard domain or non-coupon subdomain still enforces 100 POA floor
        with self.assertRaises(ValueError) as ctx_std:
            poa_domains_cli.validate_escrow_params("list", {"name": "alpha", "price": "50"})
        self.assertIn("100.000000 POA minimum", str(ctx_std.exception))

        with self.assertRaises(ValueError) as ctx_sub:
            poa_domains_cli.validate_escrow_params("list", {"name": "sub.alpha", "price": "75"})
        self.assertIn("100.000000 POA minimum", str(ctx_sub.exception))


class TestSilentPinnedStatusBanner(unittest.TestCase):
    def test_banner_creates_pins_silently_once_then_edits_in_place_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            calls = []

            def fake_http(method, url, body=None, **kwargs):
                endpoint = url.rsplit("/", 1)[-1]
                calls.append((endpoint, body))
                if endpoint == "sendMessage":
                    return 200, {"ok": True, "result": {"message_id": 777}}, {}
                if endpoint == "pinChatMessage":
                    return 200, {"ok": True, "result": True}, {}
                if endpoint == "editMessageText":
                    return 200, {"ok": True, "result": {"message_id": 777}}, {}
                return 400, {"ok": False}, {}

            with mock.patch.object(poa_notify, "http_request_json", side_effect=fake_http):
                # 1) First call creates ONE silent message and pins it silently
                r1 = poa_notify.update_status_banner(
                    section="store",
                    headline="🟢 Store online · All systems normal",
                    detail="Online",
                    severity=0,
                    state_dir=sd,
                    bot_token="123:testtok",
                    chat_id="123456789",
                )
                self.assertTrue(r1["ok"])
                self.assertTrue(r1["created"])
                self.assertTrue(r1["pinned"])
                self.assertEqual([c[0] for c in calls], ["sendMessage", "pinChatMessage"])
                self.assertTrue(calls[0][1]["disable_notification"])
                self.assertTrue(calls[1][1]["disable_notification"])

                # 2) Identical content -> ZERO Telegram API calls!
                r2 = poa_notify.update_status_banner(
                    section="store",
                    headline="🟢 Store online · All systems normal",
                    detail="Online",
                    severity=0,
                    state_dir=sd,
                    bot_token="123:testtok",
                    chat_id="123456789",
                )
                self.assertTrue(r2["ok"])
                self.assertTrue(r2["unchanged"])
                self.assertEqual(len(calls), 2)

                # 3) Status changes to paused -> ONLY editMessageText on message 777 (ZERO new messages!)
                r3 = poa_notify.update_status_banner(
                    section="store",
                    headline="⏳ Store checkout paused · orders resume automatically",
                    detail="Briefly paused while network catches up",
                    severity=2,
                    state_dir=sd,
                    bot_token="123:testtok",
                    chat_id="123456789",
                )
                self.assertTrue(r3["ok"])
                self.assertTrue(r3["edited"])
                self.assertEqual([c[0] for c in calls], ["sendMessage", "pinChatMessage", "editMessageText"])
                self.assertEqual(calls[2][1]["message_id"], 777)
                self.assertTrue(calls[2][1]["text"].startswith("⏳ Store checkout paused"))


if __name__ == "__main__":
    unittest.main()
