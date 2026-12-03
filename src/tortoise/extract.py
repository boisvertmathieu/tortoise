"""Structural skeletal extractor: condenses a local session into bounded signal excerpts.

Raw session transcripts and large file/tool output blobs are NEVER passed forward.
Only minimal, deduplicated, length-bounded evidence enters the anonymization pipeline.
"""

from __future__ import annotations

import re
from typing import Any

from tortoise.ingest import extract_text_field
from tortoise.models import FrictionScore, SessionCondensate, SessionData
from tortoise.scoring import (
    _extract_tool_command,
    _extract_tool_output,
    _is_tool_failure,
    resolve_primary_target,
)
from tortoise.state import hash_session_id


def _truncate(text: str, max_chars: int) -> str:
    cleaned = re.sub(r"[ \t]+", " ", text).strip()
    if len(cleaned) <= max_chars:
        return cleaned
    return cleaned[: max(0, max_chars - 3)].rstrip() + "..."


def _extract_error_snippet(raw_output: str, max_lines: int = 8, max_chars: int = 420) -> str:
    """Keep only high-signal error lines and stacktrace header lines, dropping verbose noise."""
    lines = [ln.rstrip() for ln in raw_output.replace("\r\n", "\n").split("\n") if ln.strip()]
    if not lines:
        return ""

    signal_re = re.compile(
        r"(?:error|exception|failed|failure|fatal|traceback|caused by|assert|syntaxerror|typeerror|\bat\s+[\w.$]+\()",
        re.IGNORECASE,
    )
    selected: list[str] = []
    for idx, line in enumerate(lines):
        if signal_re.search(line):
            selected.append(line)
            # Include up to 2 following lines for immediate stack/cause context
            for follow in lines[idx + 1 : idx + 3]:
                if follow not in selected and len(selected) < max_lines:
                    selected.append(follow)
        if len(selected) >= max_lines:
            break

    if not selected:
        selected = lines[-min(4, len(lines)) :]

    return _truncate("\n".join(selected[:max_lines]), max_chars)


def extract_condensate(
    session: SessionData,
    score: FrictionScore,
    profile: dict[str, Any],
    policy: dict[str, Any],
) -> SessionCondensate:
    """Extract a bounded skeletal friction condensate from one local session."""
    bundling_cfg = policy.get("bundling", {})
    max_excerpt = int(bundling_cfg.get("max_excerpt_chars", 320))
    max_errors = int(bundling_cfg.get("max_errors_per_session", 6))
    max_corrections = int(bundling_cfg.get("max_corrections_per_session", 5))

    correction_patterns = [
        re.compile(p, re.IGNORECASE)
        for p in profile.get("user_correction_patterns", [])
        if isinstance(p, str)
    ]

    target_type, target_name = resolve_primary_target(score)

    pending_cmds: dict[str, str] = {}
    failed_commands: list[str] = []
    error_signatures: list[str] = []
    user_corrections: list[str] = []

    for ev in session.events:
        if ev.event_type == "tool.execution_start":
            cmd = _extract_tool_command(ev)
            if cmd:
                key = str(ev.data.get("callId") or ev.event_id or "")
                if key:
                    pending_cmds[key] = cmd

        elif ev.event_type == "tool.execution_complete" and _is_tool_failure(ev):
            call_key = str(ev.data.get("callId") or ev.parent_id or "")
            cmd = _extract_tool_command(ev) or pending_cmds.get(call_key, "")
            if cmd:
                short_cmd = _truncate(cmd, max_excerpt)
                if short_cmd not in failed_commands and len(failed_commands) < max_errors:
                    failed_commands.append(short_cmd)

            output = _extract_tool_output(ev)
            if output:
                snippet = _extract_error_snippet(output, max_chars=max_excerpt + 100)
                if snippet and snippet not in error_signatures and len(error_signatures) < max_errors:
                    error_signatures.append(snippet)

        elif ev.event_type == "user.message":
            msg = extract_text_field(ev.data, ("content", "message", "text", "prompt"))
            if msg and any(rx.search(msg) for rx in correction_patterns):
                short_msg = _truncate(msg, max_excerpt)
                if short_msg not in user_corrections and len(user_corrections) < max_corrections:
                    user_corrections.append(short_msg)

    # Fallback for DB-only sessions without events.jsonl user messages
    if not user_corrections and session.turns:
        for turn in session.turns:
            if turn.user_message and any(rx.search(turn.user_message) for rx in correction_patterns):
                short_msg = _truncate(turn.user_message, max_excerpt)
                if short_msg not in user_corrections and len(user_corrections) < max_corrections:
                    user_corrections.append(short_msg)

    # Concise context summary from session summary or first user goal (bounded)
    raw_summary = session.meta.summary.strip()
    if not raw_summary and session.turns:
        raw_summary = session.turns[0].user_message.strip()
    context_summary = _truncate(raw_summary, max_excerpt) if raw_summary else ""

    signal_dicts = [
        {
            "code": s.code,
            "category": s.category,
            "weight": s.weight,
            "description": s.description,
            "evidence_count": s.evidence_count,
        }
        for s in score.signals
    ]

    return SessionCondensate(
        session_id_hash=hash_session_id(session.meta.session_id),
        raw_session_id=session.meta.session_id,
        target_type=target_type,
        target_name=target_name,
        friction_score=score.total_score,
        inferred_domain=score.inferred_domain,
        skills_invoked=list(score.skills_invoked),
        agents_invoked=list(score.agents_invoked),
        signals=signal_dicts,
        failed_commands=failed_commands,
        error_signatures=error_signatures,
        user_corrections=user_corrections,
        compaction_count=score.compaction_count,
        context_summary=context_summary,
    )
