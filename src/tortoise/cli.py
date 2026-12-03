"""Main command-line interface for Tortoise (`tortoise`)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

from tortoise import __version__
from tortoise.analyzer import (
    build_analysis_prompt,
    invoke_copilot_cli,
    parse_analysis_response,
)
from tortoise.bundler import (
    build_sanitized_bundle,
    group_condensates_by_target,
    load_and_verify_bundle_markdown,
)
from tortoise.config import (
    discover_copilot_homes,
    get_state_db_path,
    list_builtin_profiles,
    load_policy,
    load_profile,
)
from tortoise.doctor import run_doctor
from tortoise.extract import extract_condensate
from tortoise.governance import (
    aggregate_friction_cards_from_issues,
    create_draft_pr,
    fetch_open_friction_cards,
    submit_friction_card,
)
from tortoise.hooks import handle_session_end_hook, install_copilot_hooks
from tortoise.ingest import discover_sessions, load_session_data
from tortoise.linter import discover_skill_and_agent_files, lint_file
from tortoise.models import AnalysisProposal, SanitizedBundle
from tortoise.preflight import format_preflight_summary, run_preflight_gate
from tortoise.privacy.redteam import run_redteam_audit
from tortoise.scoring import resolve_primary_target, score_session
from tortoise.state import StateStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tortoise",
        description=(
            "Local-first, privacy-hardened continuous improvement CLI for "
            "GitHub Copilot CLI skills (`SKILL.md`) and agents (`.agent.md`)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"tortoise {__version__}")
    parser.add_argument("--policy", default=None, help="Path to custom redaction-policy.yaml")
    parser.add_argument("--state-db", default=None, help="Path to local SQLite state DB")
    parser.add_argument(
        "--copilot-home",
        action="append",
        dest="copilot_homes",
        default=None,
        help="Copilot CLI home directory (repeatable for Windows + WSL dual environments)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    p_doc = sub.add_parser("doctor", help="Verify local engines, tools, and Copilot CLI paths")
    p_doc.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # profiles
    sub.add_parser("profiles", help="List built-in friction scoring profiles")

    # scan
    p_scan = sub.add_parser("scan", help="Scan local Copilot sessions with 0-token friction scoring")
    p_scan.add_argument("--since", default=None, help="Filter sessions (e.g. 7d, 30d, 2026-01-01)")
    p_scan.add_argument("--repo", default=None, help="Filter by repository name or working dir substring")
    p_scan.add_argument("--branch", default=None, help="Filter by git branch substring")
    p_scan.add_argument("--limit", type=int, default=100, help="Maximum sessions to scan")
    p_scan.add_argument("--min-score", type=float, default=0.0, help="Minimum friction score to display")
    p_scan.add_argument(
        "--profile",
        action="append",
        dest="profiles",
        default=None,
        help="Friction scoring profile(s) (built-in name or YAML path; repeatable)",
    )
    p_scan.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # bundle
    p_bun = sub.add_parser(
        "bundle",
        help="Extract, anonymize (4 layers), and save reviewable friction bundles locally (0 LLM tokens)",
    )
    p_bun.add_argument("--since", default="30d", help="Session lookback window (default: 30d)")
    p_bun.add_argument("--repo", default=None, help="Repository substring filter")
    p_bun.add_argument("--target", default=None, help="Only bundle sessions matching this skill/agent/tag name")
    p_bun.add_argument("--min-score", type=float, default=2.0, help="Minimum friction score to include")
    p_bun.add_argument("--max-tokens", type=int, default=None, help="Token cap per bundle (default: 6000)")
    p_bun.add_argument("--profile", action="append", dest="profiles", default=None)
    p_bun.add_argument(
        "--include-analyzed",
        action="store_true",
        help="Include sessions already marked as analyzed or quarantined in state.db",
    )
    p_bun.add_argument("--out-dir", default=".tortoise/bundles", help="Output directory for local bundles")

    # analyze
    p_ana = sub.add_parser(
        "analyze",
        help="Run mandatory Pre-Flight Gate and synthesize skill/agent improvements via Copilot CLI",
    )
    p_ana.add_argument("--bundle", default=None, help="Existing sanitized bundle Markdown file (skip fresh scan)")
    p_ana.add_argument("--since", default="30d", help="Session lookback window if scanning fresh")
    p_ana.add_argument("--repo", default=None, help="Repository substring filter")
    p_ana.add_argument("--target", required=False, default=None, help="Target skill/agent/tag name to analyze")
    p_ana.add_argument("--target-file", default=None, help="Path to existing SKILL.md or .agent.md for exact diffing")
    p_ana.add_argument("--min-score", type=float, default=2.0, help="Minimum friction score")
    p_ana.add_argument("--max-tokens", type=int, default=None, help="Token budget cap")
    p_ana.add_argument("--profile", action="append", dest="profiles", default=None)
    p_ana.add_argument(
        "--include-analyzed",
        action="store_true",
        help="Include sessions already marked as analyzed in local state.db",
    )
    p_ana.add_argument("--model", default="", help="Optional COPILOT_MODEL override (e.g., cost-effective model)")
    p_ana.add_argument("--copilot-bin", default="copilot", help="Path/name of Copilot CLI binary")
    p_ana.add_argument("--prompt-mode", choices=["auto", "inline", "file"], default="auto")
    p_ana.add_argument("--out-dir", default=".tortoise/proposals", help="Directory to save proposal artifacts")
    p_ana.add_argument("--dump-prompt", default=None, help="Write full prompt locally and exit without calling Copilot")
    p_ana.add_argument("--mock-response", default=None, help="Parse a local mock Copilot response file (0 credits)")

    # propose
    p_prop = sub.add_parser(
        "propose",
        help="Apply a reviewed proposal on a branch and open a Draft PR (`gh pr create --draft`)",
    )
    p_prop.add_argument("--proposal", required=True, help="Path to saved proposal JSON file from `tortoise analyze`")
    p_prop.add_argument("--repo-dir", required=True, help="Path to local git checkout of central skills/agents repo")
    p_prop.add_argument("--base", default="main", help="Base branch for Draft PR (default: main)")
    p_prop.add_argument("--eval-report", default=None, help="Optional Markdown Promptfoo before/after report file")
    p_prop.add_argument("--dry-run", action="store_true", help="Preview diff and PR body without touching git/GitHub")

    # friction-card
    p_fc = sub.add_parser(
        "friction-card",
        help="Create an abstract, zero-log federated Friction Card GitHub Issue",
    )
    p_fc.add_argument("--target-type", choices=["skill", "agent", "new_skill", "new_agent"], required=True)
    p_fc.add_argument("--target-name", required=True)
    p_fc.add_argument("--area", default="general", help="Technical area or stack tag")
    p_fc.add_argument("--friction-type", required=True, help="Short friction category (e.g., wrong-trigger, missing-guardrail)")
    p_fc.add_argument("--symptom", required=True, help="Abstract symptom description (zero logs/PII)")
    p_fc.add_argument("--suggestion", required=True, help="Suggested rule or instruction improvement")
    p_fc.add_argument("--repo", default="", help="Target GitHub repo `owner/name` (default: current repo)")
    p_fc.add_argument("--dry-run", action="store_true", help="Preview sanitized Friction Card without submitting")

    # aggregate (Phase 3 maintainer workflow)
    p_agg = sub.add_parser(
        "aggregate",
        help="Maintainer workflow: aggregate open Friction Card issues into consolidated sanitized bundles",
    )
    p_agg.add_argument("--repo", default="", help="Target GitHub repo `owner/name`")
    p_agg.add_argument("--label", default="friction-card", help="GitHub Issue label (default: friction-card)")
    p_agg.add_argument("--target", default="", help="Optional filter for a specific skill/agent name")
    p_agg.add_argument("--issues-json", default=None, help="Offline JSON file of issues (for testing/dry-run)")
    p_agg.add_argument("--out-dir", default=".tortoise/aggregated", help="Output directory for consolidated bundles")

    # lint
    p_lint = sub.add_parser(
        "lint",
        help="Deterministic 0-LLM security & schema linter for `SKILL.md` and `.agent.md` files",
    )
    p_lint.add_argument("paths", nargs="+", help="Files or directories to lint")
    p_lint.add_argument("--strict-warnings", action="store_true", help="Exit non-zero on warnings as well as errors")
    p_lint.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # audit-privacy
    p_aud = sub.add_parser(
        "audit-privacy",
        help="Run built-in synthetic red-team privacy self-test (verify 0 critical leaks)",
    )
    p_aud.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    # hook-ingest
    p_hi = sub.add_parser(
        "hook-ingest",
        help="Internal 0-token handler invoked by Copilot CLI `sessionEnd` hook (reads JSON from stdin)",
    )
    p_hi.add_argument("--profile", action="append", dest="profiles", default=None)
    p_hi.add_argument("--quiet", action="store_true", help="Suppress non-actionable output")

    # install-hooks
    p_ih = sub.add_parser(
        "install-hooks",
        help="Install cross-platform Bash & PowerShell `sessionEnd` hooks into ~/.copilot/hooks/",
    )
    p_ih.add_argument("--hooks-dir", default=None, help="Custom hooks directory (default: ~/.copilot/hooks)")
    p_ih.add_argument("--profile", action="append", dest="profiles", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "doctor":
            return _cmd_doctor(args)
        if args.command == "profiles":
            return _cmd_profiles()
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "bundle":
            return _cmd_bundle(args)
        if args.command == "analyze":
            return _cmd_analyze(args)
        if args.command == "propose":
            return _cmd_propose(args)
        if args.command == "friction-card":
            return _cmd_friction_card(args)
        if args.command == "aggregate":
            return _cmd_aggregate(args)
        if args.command == "lint":
            return _cmd_lint(args)
        if args.command == "audit-privacy":
            return _cmd_audit_privacy(args)
        if args.command == "hook-ingest":
            return _cmd_hook_ingest(args)
        if args.command == "install-hooks":
            return _cmd_install_hooks(args)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    info = run_doctor(args.policy, args.copilot_homes, args.state_db)
    if args.as_json:
        print(json.dumps(info, indent=2))
        return 1 if info["strict_blockers"] else 0

    print("Tortoise Environment Diagnostics")
    print("=" * 60)
    print(f"OS / Python       : {info['os']} / Python {info['python']}")
    print(f"Privacy Profile   : {info['privacy_profile']}")
    print(f"Built-in Profiles : {', '.join(info['builtin_profiles'])}")
    print("\nPrivacy Engines:")
    for k, v in info["engines"].items():
        status = f"OK ({v})" if isinstance(v, str) else ("OK" if v else "not installed")
        print(f"  - {k:<24}: {status}")
    print("\nCLI Tools:")
    for k, v in info["cli_tools"].items():
        print(f"  - {k:<24}: {v if v else 'not found on PATH'}")
    print("\nCopilot CLI Homes:")
    for h in info["copilot_homes"]:
        print(
            f"  - {h['path']} (exists={h['exists']}, "
            f"session-store.db={h['has_session_store_db']}, "
            f"events.jsonl={h['events_jsonl_count']})"
        )
    counts_str = (
        ", ".join(f"{k}={v}" for k, v in sorted(info.get("state_counts", {}).items()))
        or "empty"
    )
    print(f"\nLocal State DB    : {info['state_db']} (exists={info['state_db_exists']}, sessions: {counts_str})")

    if info["strict_blockers"]:
        print("\n[STRICT PROFILE BLOCKERS]:")
        for b in info["strict_blockers"]:
            print(f"  ! {b}")
        return 1
    return 0


def _cmd_profiles() -> int:
    print("Available built-in friction scoring profiles:")
    for name in list_builtin_profiles():
        prof = load_profile([name])
        print(f"  - {name:<18} {prof.get('description', '')}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    homes = discover_copilot_homes(args.copilot_homes)
    profile = load_profile(args.profiles)
    store = StateStore(get_state_db_path(args.state_db))

    metas = discover_sessions(
        homes,
        since=args.since,
        repo_filter=args.repo,
        branch_filter=args.branch,
        limit=args.limit,
    )

    rows: list[dict[str, Any]] = []
    for meta in metas:
        sdata = load_session_data(meta)
        score = score_session(sdata, profile)
        t_type, t_name = resolve_primary_target(score)
        store.upsert_session(meta, score, t_type, t_name)
        if score.total_score >= args.min_score:
            rows.append(
                {
                    "session_id": meta.session_id,
                    "score": score.total_score,
                    "priority": score.priority,
                    "target_type": t_type,
                    "target_name": t_name,
                    "domain": score.inferred_domain,
                    "signals": [s.code for s in score.signals],
                    "compactions": score.compaction_count,
                    "updated_at": meta.updated_at or meta.created_at,
                }
            )

    rows.sort(key=lambda r: r["score"], reverse=True)
    if args.as_json:
        print(json.dumps(rows, indent=2))
        return 0

    if not rows:
        print("No matching Copilot CLI sessions found (0 tokens used).")
        return 0

    print(f"Scanned {len(metas)} session(s) — showing {len(rows)} meeting min-score {args.min_score} (0 LLM tokens):")
    print(f"{'SCORE':>6}  {'PRIO':<6}  {'TARGET':<28}  {'SIGNALS'}")
    print("-" * 80)
    for r in rows:
        target_lbl = f"{r['target_type']}:{r['target_name']}"[:28]
        sigs = ", ".join(r["signals"][:4]) or "none"
        print(f"{r['score']:6.1f}  {r['priority']:<6}  {target_lbl:<28}  {sigs}")
    return 0


def _collect_bundles(
    args: argparse.Namespace, policy: dict[str, Any]
) -> list[SanitizedBundle]:
    homes = discover_copilot_homes(args.copilot_homes)
    profile = load_profile(getattr(args, "profiles", None))
    store = StateStore(get_state_db_path(args.state_db))
    status_map = store.get_session_status_map()
    include_analyzed = bool(getattr(args, "include_analyzed", False))

    if not args.copilot_homes:
        seen_homes = {str(h) for h in homes}
        for info in status_map.values():
            recorded_home = info.get("source_home", "")
            if recorded_home and recorded_home not in seen_homes:
                seen_homes.add(recorded_home)
                homes.append(Path(recorded_home))

    metas = discover_sessions(
        homes,
        since=getattr(args, "since", "30d"),
        repo_filter=getattr(args, "repo", None),
        limit=200,
    )

    condensates = []
    for meta in metas:
        prev = status_map.get(meta.session_id)
        if prev and not include_analyzed:
            prev_status = prev.get("status", "")
            if prev_status == "quarantined":
                continue
            if prev_status == "analyzed":
                cur_upd = meta.updated_at or meta.created_at
                prev_upd = prev.get("updated_at", "")
                if not (cur_upd and prev_upd and cur_upd > prev_upd):
                    continue

        sdata = load_session_data(meta)
        score = score_session(sdata, profile)
        t_type, t_name = resolve_primary_target(score)
        store.upsert_session(meta, score, t_type, t_name)
        if score.total_score < float(getattr(args, "min_score", 2.0)):
            continue
        target_filter = getattr(args, "target", None)
        if target_filter and target_filter.lower() != t_name.lower():
            continue
        condensates.append(extract_condensate(sdata, score, profile, policy))

    grouped = group_condensates_by_target(condensates)
    bundles: list[SanitizedBundle] = []
    for (t_type, t_name), items in grouped.items():
        bundle = build_sanitized_bundle(
            target_type=t_type,
            target_name=t_name,
            condensates=items,
            policy=policy,
            max_tokens=getattr(args, "max_tokens", None),
        )
        # Persist quarantine state locally
        for qid in bundle.quarantined_session_ids:
            store.mark_quarantined(
                qid,
                "; ".join(bundle.report.quarantine_reasons) or "critical_sensitive_data",
                list(bundle.report.counts_by_entity.keys()),
            )
        bundles.append(bundle)
    return bundles


def _save_bundle_files(bundle: SanitizedBundle, out_dir: Path, state_db: str | None) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in bundle.target_name).strip("-") or "target"
    bundle_path = out_dir / f"{safe_name}.{bundle.bundle_id}.bundle.md"
    report_path = out_dir / f"{safe_name}.{bundle.bundle_id}.redaction-report.json"

    bundle_path.write_text(bundle.markdown, encoding="utf-8")
    report_path.write_text(json.dumps(bundle.report.to_dict(), indent=2), encoding="utf-8")

    store = StateStore(get_state_db_path(state_db))
    store.record_bundle(
        bundle_id=bundle.bundle_id,
        target_type=bundle.target_type,
        target_name=bundle.target_name,
        session_count=bundle.session_count,
        quarantined_count=bundle.quarantined_session_count,
        estimated_tokens=bundle.estimated_tokens,
        bundle_path=str(bundle_path),
        report_path=str(report_path),
        status="ready" if bundle.report.passed else "blocked",
        session_ids=bundle.included_session_ids,
    )
    return bundle_path, report_path


def _cmd_bundle(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    bundles = _collect_bundles(args, policy)
    if not bundles:
        print("No high-friction sessions matched the filter criteria.")
        return 0

    out_dir = Path(args.out_dir)
    exit_code = 0
    for bundle in bundles:
        bpath, rpath = _save_bundle_files(bundle, out_dir, args.state_db)
        print(format_preflight_summary(bundle))
        print(f"Saved bundle : {bpath}")
        print(f"Saved report : {rpath}\n")
        if not bundle.report.passed:
            exit_code = 2
    return exit_code


def _cmd_analyze(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)

    if args.bundle:
        bpath = Path(args.bundle)
        if not bpath.is_file():
            raise FileNotFoundError(f"Bundle file not found: {bpath}")
        raw_md = bpath.read_text(encoding="utf-8")
        t_type_hint = (
            "agent"
            if (args.target_file and str(args.target_file).endswith(".agent.md"))
            else None
        )
        bundle = load_and_verify_bundle_markdown(
            raw_markdown=raw_md,
            policy=policy,
            fallback_bundle_id=bpath.stem,
            target_name_override=args.target,
            target_type_hint=t_type_hint,
            location=str(bpath),
        )
    else:
        bundles = _collect_bundles(args, policy)
        if not bundles:
            print("No eligible sessions found to analyze.")
            return 0
        bundles.sort(key=lambda b: b.session_count, reverse=True)
        bundle = bundles[0]

    prompt, target_path = build_analysis_prompt(
        bundle,
        target_file_path=args.target_file,
        policy=policy,
    )

    if args.dump_prompt:
        if not bundle.report.passed:
            print(format_preflight_summary(bundle))
            print("[FAIL-CLOSED] Refusing to dump prompt for a blocked/quarantined bundle.", file=sys.stderr)
            return 2
        dump_path = Path(args.dump_prompt)
        dump_path.parent.mkdir(parents=True, exist_ok=True)
        dump_path.write_text(prompt, encoding="utf-8")
        print(f"Sanitized prompt written locally to {dump_path} (0 Copilot requests used).")
        return 0

    if args.mock_response:
        mock_path = Path(args.mock_response)
        raw_resp = mock_path.read_text(encoding="utf-8")
        model_used = "mock-offline"
    else:
        # Mandatory Human Pre-Flight Gate before ANY external LLM call
        approved = run_preflight_gate(bundle, payload_override=prompt)
        if not approved:
            return 2
        raw_resp = invoke_copilot_cli(
            prompt=prompt,
            model=args.model,
            copilot_bin=args.copilot_bin,
            prompt_mode=args.prompt_mode,
        )
        model_used = args.model or "copilot-default"

    proposal = parse_analysis_response(
        raw_response=raw_resp,
        target_type=bundle.target_type,
        target_name=bundle.target_name,
        target_path=target_path,
        model_used=model_used,
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = "".join(c if c.isalnum() or c in "-_" else "-" for c in bundle.target_name).strip("-") or "target"
    json_path = out_dir / f"{slug}.{bundle.bundle_id}.proposal.json"
    md_path = out_dir / f"{slug}.{bundle.bundle_id}.proposal.md"

    json_path.write_text(json.dumps(dataclasses.asdict(proposal), indent=2), encoding="utf-8")
    md_path.write_text(proposal.raw_response, encoding="utf-8")

    store = StateStore(get_state_db_path(args.state_db))
    analyzed_ids = list(bundle.included_session_ids)
    if not analyzed_ids and bundle.bundle_id:
        analyzed_ids = store.get_bundle_session_ids(bundle.bundle_id)
    store.mark_status(analyzed_ids, "analyzed")

    print(f"\nProposal saved:")
    print(f"  JSON : {json_path}")
    print(f"  MD   : {md_path}")
    print(f"\nNext step: review the diff, then run:")
    print(f"  tortoise propose --proposal {json_path} --repo-dir <path-to-skills-repo>")
    return 0


def _cmd_propose(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    prop_data = json.loads(Path(args.proposal).read_text(encoding="utf-8"))
    proposal = AnalysisProposal(**prop_data)
    eval_md = ""
    if args.eval_report:
        eval_md = Path(args.eval_report).read_text(encoding="utf-8")

    result = create_draft_pr(
        proposal=proposal,
        repo_dir=Path(args.repo_dir),
        base_branch=args.base,
        policy=policy,
        eval_report_md=eval_md,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2))
    return 0


def _cmd_friction_card(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    result = submit_friction_card(
        target_type=args.target_type,
        target_name=args.target_name,
        domain_area=args.area,
        friction_type=args.friction_type,
        abstract_symptom=args.symptom,
        suggested_rule=args.suggestion,
        policy=policy,
        repo_slug=args.repo,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2))
    return 0


def _cmd_aggregate(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    if args.issues_json:
        issues = json.loads(Path(args.issues_json).read_text(encoding="utf-8"))
    else:
        issues = fetch_open_friction_cards(repo_slug=args.repo, label=args.label)

    bundles = aggregate_friction_cards_from_issues(issues, policy, target_filter=args.target)
    if not bundles:
        print("No open Friction Cards matched the filter.")
        return 0

    out_dir = Path(args.out_dir)
    for bundle in bundles.values():
        bpath, rpath = _save_bundle_files(bundle, out_dir, args.state_db)
        print(format_preflight_summary(bundle))
        print(f"Consolidated bundle : {bpath}")
        print(f"Privacy report      : {rpath}\n")
    return 0


def _cmd_lint(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    files = discover_skill_and_agent_files([Path(p) for p in args.paths])
    if not files:
        print("No `SKILL.md` or `*.agent.md` files found in the given path(s).")
        return 0

    all_findings = []
    for f in files:
        all_findings.extend(lint_file(f, policy=policy))

    errors = [f for f in all_findings if f.severity == "error"]
    warnings = [f for f in all_findings if f.severity == "warning"]

    if args.as_json:
        print(json.dumps([dataclasses.asdict(f) for f in all_findings], indent=2))
    else:
        print(f"Linted {len(files)} file(s): {len(errors)} error(s), {len(warnings)} warning(s).")
        for f in all_findings:
            loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
            print(f"  [{f.severity.upper():<7}] {f.rule_id} {loc} — {f.message}")

    if errors or (args.strict_warnings and warnings):
        return 1
    return 0


def _cmd_audit_privacy(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    all_ok, results = run_redteam_audit(policy)
    if args.as_json:
        print(json.dumps({"passed": all_ok, "results": results}, indent=2))
        return 0 if all_ok else 1

    print("Tortoise Local Privacy Red-Team Audit (Synthetic Traps)")
    print("=" * 72)
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        q_lbl = " [QUARANTINED]" if r["quarantined"] else ""
        print(f"  [{mark}] {r['case_id']:<34}{q_lbl}")
        for fail in r["failures"]:
            print(f"         -> {fail}")
    print("=" * 72)
    passed_cnt = sum(1 for r in results if r["passed"])
    print(f"Result: {passed_cnt}/{len(results)} privacy red-team cases passed.")
    return 0 if all_ok else 1


def _cmd_hook_ingest(args: argparse.Namespace) -> int:
    raw_stdin = "" if sys.stdin.isatty() else sys.stdin.read()
    homes = discover_copilot_homes(args.copilot_homes)
    res = handle_session_end_hook(
        raw_stdin=raw_stdin,
        copilot_homes=homes,
        profile_names=args.profiles,
        state_db_path=get_state_db_path(args.state_db),
    )
    if not args.quiet:
        if res.get("indexed") and res.get("priority") in ("high", "medium"):
            print(
                f"[tortoise] Friction detected ({res['priority']}, score={res['friction_score']}) "
                f"on {res['target_type']}:{res['target_name']}. Run `tortoise bundle` during your weekly review."
            )
    return 0


def _cmd_install_hooks(args: argparse.Namespace) -> int:
    target = Path(args.hooks_dir).expanduser() if args.hooks_dir else None
    paths = install_copilot_hooks(target_dir=target, profiles=args.profiles)
    print("Installed 0-token Copilot CLI `sessionEnd` hook:")
    for k, v in paths.items():
        print(f"  - {k:<18}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
