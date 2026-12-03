"""Mandatory Human Pre-Flight Gate before any sanitized bundle is sent to Copilot CLI."""

from __future__ import annotations

import sys
from typing import Callable

from tortoise.models import SanitizedBundle


def format_preflight_summary(bundle: SanitizedBundle) -> str:
    """Build a concise human-readable privacy & budget summary for Pre-Flight review."""
    rep = bundle.report
    lines: list[str] = [
        "=" * 72,
        "TORTOISE PRE-FLIGHT PRIVACY REVIEW (HUMAN GATE)",
        "=" * 72,
        f"Bundle ID          : {bundle.bundle_id}",
        f"Target             : {bundle.target_type} / {bundle.target_name}",
        f"Included Sessions  : {bundle.session_count}",
        f"Quarantined        : {bundle.quarantined_session_count} (excluded — zero dispatch)",
        f"Estimated Tokens   : ~{bundle.estimated_tokens}",
        f"Engines Executed   : {', '.join(rep.engines_used) or 'none'}",
        f"Privacy Gate Status: {'PASS (eligible for review)' if rep.passed else 'BLOCKED (fail-closed)'}",
    ]

    if rep.missing_required_engines:
        lines.append("")
        lines.append("[BLOCKED] Missing required privacy engines (strict profile):")
        for eng in rep.missing_required_engines:
            lines.append(f"  - {eng}")

    if rep.quarantine_reasons:
        lines.append("")
        lines.append("[QUARANTINE / BLOCK REASONS]:")
        for reason in rep.quarantine_reasons:
            lines.append(f"  - {reason}")

    if rep.counts_by_entity:
        lines.append("")
        lines.append("Redaction Summary (counts only — zero raw values logged):")
        for entity, count in sorted(rep.counts_by_entity.items()):
            lines.append(f"  - {entity}: {count}")
    else:
        lines.append("")
        lines.append("Redaction Summary  : 0 sensitive items detected in extracted signals.")

    if rep.prompt_injection_warnings:
        lines.append("")
        lines.append("[WARNING] Potential indirect prompt-injection patterns detected & defanged:")
        for warn in rep.prompt_injection_warnings:
            lines.append(f"  - {warn}")

    lines.append("=" * 72)
    return "\n".join(lines)


def run_preflight_gate(
    bundle: SanitizedBundle,
    input_fn: Callable[[str], str] = input,
    show_full_bundle: bool = True,
    payload_override: str | None = None,
) -> bool:
    """Display the full redaction report and sanitized payload and require explicit human approval.

    Returns True ONLY if:
    1. Layer 4 fail-closed verification passed (`bundle.report.passed is True`), AND
    2. The human explicitly types `y` or `yes`.
    """
    print(format_preflight_summary(bundle))

    if not bundle.report.passed:
        print(
            "\n[FAIL-CLOSED] Dispatch aborted. Resolve the missing engines or review "
            "quarantined sessions locally before retrying.",
            file=sys.stderr,
        )
        return False

    if show_full_bundle:
        exact_payload = payload_override if payload_override is not None else bundle.markdown
        print("\n--- BEGIN EXACT SANITIZED PAYLOAD TO BE SENT TO COPILOT CLI ---\n")
        print(exact_payload)
        print("--- END EXACT SANITIZED PAYLOAD ---\n")

    try:
        answer = input_fn(
            "Have you inspected the sanitized payload above and confirmed zero sensitive data?\n"
            "Proceed with sending this bundle to GitHub Copilot CLI? [y/N]: "
        )
    except EOFError:
        print("\n[ABORTED] Non-interactive stdin cannot approve Pre-Flight Gate.", file=sys.stderr)
        return False

    approved = answer.strip().lower() in ("y", "yes", "o", "oui")
    if not approved:
        print("Pre-Flight Gate declined. Zero data sent to Copilot CLI.")
    return approved
