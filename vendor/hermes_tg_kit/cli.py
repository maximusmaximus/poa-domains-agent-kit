"""Unified CLI for hermes-tg-kit (`python -m hermes_tg_kit ...`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List, Optional

from . import confirm, jobs, lifecycle, media, notify, resume
from .config import KitConfig
from .http import redact_secrets


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="hermes-tg-kit — Generic Hermes Telegram UX, Jobs, Approvals & Resume CLI")
    parser.add_argument("--app", default="agent")
    parser.add_argument("--prefix", default="htk")
    parser.add_argument("--state-dir", default=None)
    sub = parser.add_subparsers(dest="group", required=True)

    # jobs
    p_jobs = sub.add_parser("jobs", help="Live job progress, ETA, and cooperative pause/stop control")
    jsub = p_jobs.add_subparsers(dest="cmd", required=True)
    p_jst = jsub.add_parser("status")
    p_jst.add_argument("--card", action="store_true")
    p_jst.add_argument("--send-card", action="store_true")
    p_jst.add_argument("--edit-card", action="store_true")
    jsub.add_parser("is-busy")
    p_jrec = jsub.add_parser("record")
    p_jrec.add_argument("--job", required=True)
    p_jrec.add_argument("--done", type=int, required=True)
    p_jrec.add_argument("--total", type=int, required=True)
    p_jrec.add_argument("--step", default="")
    p_jrec.add_argument("--status", default="running", choices=["running", "paused_hold", "done", "failed", "partial"])
    p_jrec.add_argument("--failed", type=int, default=0)
    p_jrec.add_argument("--started-at", type=float, default=None)
    p_jrec.add_argument("--hold-reason", default="")
    p_jrec.add_argument("--pid", type=int, default=None)
    p_jrec.add_argument("--update-card", action="store_true")
    p_jrec.add_argument("--update-banner", action="store_true")
    for act in ("pause", "stop", "clear-control"):
        p_act = jsub.add_parser(act)
        if act != "clear-control":
            p_act.add_argument("--reason", default=f"user_{act}")
    p_jres = jsub.add_parser("resume", help="Clear pause flag and resume interrupted jobs")
    p_jres.add_argument("--script-dir", required=True)
    p_jres.add_argument("--dry-run", action="store_true")
    p_jdis = jsub.add_parser("discard", help="Discard an interrupted job from the resume queue")
    p_jdis.add_argument("--job-id", required=True)

    # notify
    p_not = sub.add_parser("notify", help="Silent pinned banner, live ETA card, draft pill, inline prompts, media")
    nsub = p_not.add_subparsers(dest="cmd", required=True)
    p_nsend = nsub.add_parser("send")
    p_nsend.add_argument("--text", required=True)
    p_nsend.add_argument("--silent", action="store_true")
    p_nphoto = nsub.add_parser("photo")
    p_nphoto.add_argument("--file", required=True)
    p_nphoto.add_argument("--caption", default="")
    p_nphoto.add_argument("--silent", action="store_true")
    p_ndoc = nsub.add_parser("document")
    p_ndoc.add_argument("--file", required=True)
    p_ndoc.add_argument("--caption", default="")
    p_ndoc.add_argument("--silent", action="store_true")
    p_npreset = nsub.add_parser("preset")
    p_npreset.add_argument("preset")
    p_npreset.add_argument("--text", default="")
    p_npreset.add_argument("--silent", action="store_true")
    p_ban = nsub.add_parser("banner")
    p_ban.add_argument("--section", default=None)
    p_ban.add_argument("--headline", default="")
    p_ban.add_argument("--detail", default="")
    p_ban.add_argument("--severity", type=int, default=0)
    p_ban.add_argument("--clear-section", default=None)
    p_ban.add_argument("--force", action="store_true")
    p_ask = nsub.add_parser("ask-inline")
    p_ask.add_argument("--question", required=True)
    p_ask.add_argument("--option", action="append", required=True)
    p_ask.add_argument("--cols", type=int, default=2)
    p_ask.add_argument("--no-cancel", action="store_true")
    p_pill = nsub.add_parser("pill")
    p_pill.add_argument("text")
    p_pill.add_argument("--draft-id", type=int, default=1)

    # confirm
    p_con = sub.add_parser("confirm", help="Inspect or clear staged approvals")
    csub = p_con.add_subparsers(dest="cmd", required=True)
    csub.add_parser("list")
    csub.add_parser("list-staged")
    csub.add_parser("cancel-all")

    # resume
    p_res = sub.add_parser("resume", help="List or resume interrupted HMAC-signed jobs")
    rsub = p_res.add_subparsers(dest="cmd", required=True)
    rsub.add_parser("list")
    p_rr = rsub.add_parser("run")
    p_rr.add_argument("--script-dir", required=True)
    p_rr.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    cfg = KitConfig(
        app_name=args.app,
        callback_prefix=args.prefix,
        token_prefix=f"{args.prefix}1_",
        state_dir=Path(args.state_dir) if args.state_dir else KitConfig().state_dir,
    )

    try:
        if args.group == "jobs":
            if args.cmd == "status":
                snap = jobs.collect_live_snapshot(cfg)
                card = jobs.format_jobs_card(snap)
                if args.send_card or args.edit_card:
                    tg = notify.send_or_edit_progress_card(
                        cfg,
                        card,
                        inline_rows=notify.recommend_inline_rows(cfg, snap),
                        force_new=bool(args.send_card and not args.edit_card),
                    )
                    print(json.dumps({"ok": True, "card": card, "telegram": tg}, indent=2))
                elif args.card:
                    print(card)
                else:
                    print(json.dumps({**snap, "telegram_card": card}, indent=2))
                return 0
            if args.cmd == "is-busy":
                print(jobs.busy_count(cfg))
                return 0
            if args.cmd == "record":
                rec = jobs.record_job(
                    cfg,
                    job=args.job,
                    done=args.done,
                    total=args.total,
                    step=args.step,
                    status=args.status,
                    failed=args.failed,
                    started_at=args.started_at,
                    hold_reason=args.hold_reason,
                    pid=args.pid,
                )
                if args.update_card:
                    snap = jobs.collect_live_snapshot(cfg)
                    notify.send_or_edit_progress_card(cfg, jobs.format_jobs_card(snap), inline_rows=notify.recommend_inline_rows(cfg, snap))
                if args.update_banner:
                    if args.status in ("running", "paused_hold"):
                        eta_h = rec.get("eta_human") or ""
                        suf = f" · {eta_h}" if eta_h else ""
                        notify.update_status_banner(
                            cfg,
                            section="batch",
                            headline=f"⏳ {args.job}: {args.done}/{args.total}{suf}",
                            detail=f"{args.job} {args.done}/{args.total}{suf}",
                            severity=2 if args.status == "paused_hold" else 1,
                        )
                    else:
                        notify.update_status_banner(cfg, clear_section="batch")
                print(json.dumps({"ok": True, **rec}, indent=2))
                return 0
            if args.cmd == "pause":
                print(json.dumps(jobs.set_job_control(cfg, "pause", reason=args.reason), indent=2))
                return 0
            if args.cmd == "stop":
                print(json.dumps(jobs.set_job_control(cfg, "stop", reason=args.reason), indent=2))
                return 0
            if args.cmd == "clear-control":
                print(json.dumps(jobs.set_job_control(cfg, "run"), indent=2))
                return 0
            if args.cmd == "resume":
                jobs.set_job_control(cfg, "run")
                res = resume.resume_interrupted_jobs(cfg, script_dir=Path(args.script_dir), dry_run=args.dry_run)
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "discard":
                ok = resume.cancel_resumable_job(cfg, args.job_id)
                print(json.dumps({"ok": ok, "job_id": args.job_id}, indent=2))
                return 0 if ok else 2

        if args.group == "notify":
            if args.cmd == "send":
                res = notify.send_inline(cfg, args.text, silent=args.silent)
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "photo":
                res = media.send_photo(cfg, args.file, caption=args.caption, silent=args.silent)
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "document":
                res = media.send_document(cfg, args.file, caption=args.caption, silent=args.silent)
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "preset":
                res = lifecycle.send_preset_safe(cfg, args.preset, text=args.text, silent=args.silent)
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "banner":
                res = notify.update_status_banner(
                    cfg,
                    section=args.section if not args.clear_section else None,
                    headline=args.headline,
                    detail=args.detail,
                    severity=args.severity,
                    clear_section=args.clear_section,
                    force=args.force,
                )
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "ask-inline":
                res = notify.ask_inline_buttons(cfg, args.question, args.option, cols=args.cols, include_cancel=not args.no_cancel)
                print(json.dumps(res, indent=2))
                return 0 if res.get("ok") else 2
            if args.cmd == "pill":
                print(json.dumps(notify.send_draft_pill(cfg, args.text, draft_id=args.draft_id), indent=2))
                return 0

        if args.group == "confirm":
            if args.cmd == "list":
                print(json.dumps(confirm.list_pending(cfg), indent=2))
                return 0
            if args.cmd == "list-staged":
                print(json.dumps({"ok": True, "staged_actions": confirm.list_pending_actions(cfg)}, indent=2))
                return 0
            if args.cmd == "cancel-all":
                print(json.dumps({"ok": True, "cleared": confirm.cancel_all(cfg)}, indent=2))
                return 0

        if args.group == "resume":
            if args.cmd == "list":
                print(json.dumps({"ok": True, **resume.list_resumable_jobs(cfg)}, indent=2))
                return 0
            if args.cmd == "run":
                print(json.dumps(resume.resume_interrupted_jobs(cfg, script_dir=Path(args.script_dir), dry_run=args.dry_run), indent=2))
                return 0

        return 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": redact_secrets(str(exc))}, indent=2))
        return 2
