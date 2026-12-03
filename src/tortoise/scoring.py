"""Zero-token heuristic friction scorer with pluggable language/framework profiles."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from tortoise.ingest import extract_text_field
from tortoise.models import EventRecord, FrictionScore, FrictionSignal, SessionData


def _compile_patterns(patterns: list[str]) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for raw in patterns:
        try:
            compiled.append(re.compile(raw, re.IGNORECASE))
        except re.error:
            continue
    return compiled


def _extract_skill_name(ev: EventRecord) -> str:
    for key in ("skillName", "skill", "name", "id"):
        val = ev.data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    path_val = ev.data.get("path")
    if isinstance(path_val, str) and path_val.strip():
        parts = path_val.replace("\\", "/").strip("/").split("/")
        if len(parts) >= 2 and parts[-1].lower() == "skill.md":
            return parts[-2]
        return parts[-1]
    return ""


def _extract_agent_name(ev: EventRecord) -> str:
    for key in ("agentName", "agent", "subagent", "role", "name", "typeName"):
        val = ev.data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _extract_tool_name(ev: EventRecord) -> str:
    for key in ("toolName", "tool", "name"):
        val = ev.data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "unknown_tool"


def _extract_tool_command(ev: EventRecord) -> str:
    for key in ("command", "commandLine", "cmd", "input"):
        val = ev.data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    args = ev.data.get("arguments") or ev.data.get("args") or ev.data.get("params")
    if isinstance(args, dict):
        for key in ("command", "commandLine", "cmd", "script"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _is_tool_failure(ev: EventRecord) -> bool:
    if ev.data.get("success") is False:
        return True
    status = str(ev.data.get("status") or "").lower()
    if status in ("error", "failed", "failure", "timeout"):
        return True
    exit_code = ev.data.get("exitCode")
    if isinstance(exit_code, int) and exit_code != 0:
        return True
    result = ev.data.get("result")
    if isinstance(result, dict):
        if result.get("success") is False or result.get("isError") is True:
            return True
        rc = result.get("exitCode")
        if isinstance(rc, int) and rc != 0:
            return True
    return False


def _extract_tool_output(ev: EventRecord) -> str:
    parts: list[str] = []
    for key in ("error", "stderr", "message", "output"):
        val = ev.data.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val)
    result = ev.data.get("result")
    if isinstance(result, dict):
        for key in ("error", "stderr", "content", "output", "message"):
            val = result.get(key)
            if isinstance(val, str) and val.strip():
                parts.append(val)
    elif isinstance(result, str) and result.strip():
        parts.append(result)
    return "\n".join(parts)


def score_session(session: SessionData, profile: dict[str, Any]) -> FrictionScore:
    """Compute a deterministic 0-token friction score and objective signals for a session."""
    weights = profile.get("weights", {})
    thresholds = profile.get("thresholds", {"high": 8.0, "medium": 4.0, "low": 1.5})
    correction_re = _compile_patterns(profile.get("user_correction_patterns", []))
    build_cmd_re = _compile_patterns(profile.get("build_test_command_patterns", []))

    error_rules: list[tuple[str, re.Pattern[str], float]] = []
    for rule in profile.get("error_patterns", []):
        if isinstance(rule, dict) and rule.get("pattern"):
            try:
                error_rules.append(
                    (
                        str(rule.get("name", "error")),
                        re.compile(str(rule["pattern"]), re.IGNORECASE),
                        float(rule.get("weight", 1.5)),
                    )
                )
            except re.error:
                continue

    task_rules: list[tuple[str, re.Pattern[str]]] = []
    for rule in profile.get("task_classifiers", []):
        if isinstance(rule, dict) and rule.get("pattern"):
            try:
                task_rules.append(
                    (str(rule.get("tag", "general")), re.compile(str(rule["pattern"]), re.IGNORECASE))
                )
            except re.error:
                continue

    skills_invoked: list[str] = []
    agents_invoked: list[str] = []
    failed_tools: Counter[str] = Counter()
    build_cmd_failures = 0
    compaction_count = 0
    permission_denials = 0
    user_correction_count = 0
    failures_after_skill: Counter[str] = Counter()
    corrections_after_skill: Counter[str] = Counter()
    failures_after_agent: Counter[str] = Counter()
    error_hits: Counter[str] = Counter()
    error_weights: dict[str, float] = {}
    task_tag_hits: Counter[str] = Counter()

    active_skill = ""
    active_agent = ""
    pending_tool_commands: dict[str, str] = {}
    all_user_text: list[str] = []

    for ev in session.events:
        etype = ev.event_type

        if etype in ("skill.invoked", "skill.loaded", "skill.activated"):
            sname = _extract_skill_name(ev)
            if sname:
                if sname not in skills_invoked:
                    skills_invoked.append(sname)
                active_skill = sname

        elif etype in ("subagent.started", "agent.selected", "agent.invoked", "session.agent_changed"):
            aname = _extract_agent_name(ev)
            if aname:
                if aname not in agents_invoked:
                    agents_invoked.append(aname)
                active_agent = aname

        elif etype == "tool.execution_start":
            tname = _extract_tool_name(ev)
            cmd = _extract_tool_command(ev)
            if cmd:
                key = str(ev.data.get("callId") or ev.event_id or tname)
                pending_tool_commands[key] = cmd

        elif etype == "tool.execution_complete":
            tname = _extract_tool_name(ev)
            call_key = str(ev.data.get("callId") or ev.parent_id or tname)
            cmd = _extract_tool_command(ev) or pending_tool_commands.get(call_key, "")
            output = _extract_tool_output(ev)
            failed = _is_tool_failure(ev)

            if failed:
                failed_tools[tname] += 1
                if active_skill:
                    failures_after_skill[active_skill] += 1
                if active_agent:
                    failures_after_agent[active_agent] += 1
                if cmd and any(rx.search(cmd) for rx in build_cmd_re):
                    build_cmd_failures += 1
                for ename, rx, ew in error_rules:
                    if rx.search(output):
                        error_hits[ename] += 1
                        error_weights[ename] = ew

        elif etype == "user.message":
            msg = extract_text_field(ev.data, ("content", "message", "text", "prompt"))
            if msg:
                all_user_text.append(msg)
                if any(rx.search(msg) for rx in correction_re):
                    user_correction_count += 1
                    if active_skill:
                        corrections_after_skill[active_skill] += 1

        elif etype == "session.compaction_start":
            compaction_count += 1

        elif etype == "permission.completed":
            decision = str(ev.data.get("decision") or ev.data.get("outcome") or "").lower()
            if decision in ("denied", "deny", "rejected", "cancelled"):
                permission_denials += 1

    # Also inspect turns if events had no user.message records (e.g., DB-only session)
    if not all_user_text and session.turns:
        for turn in session.turns:
            if turn.user_message:
                all_user_text.append(turn.user_message)
                if any(rx.search(turn.user_message) for rx in correction_re):
                    user_correction_count += 1

    # Classify recurring tasks across user messages and summary
    combined_context = "\n".join(all_user_text + [session.meta.summary])
    for tag, rx in task_rules:
        matches = rx.findall(combined_context)
        if matches:
            task_tag_hits[tag] += len(matches)

    signals: list[FrictionSignal] = []

    # 1. Skill friction signals
    for sname, cnt in failures_after_skill.items():
        if cnt >= 1:
            w = float(weights.get("skill_invoked_with_failure", 4.0)) * min(cnt, 3) / 1.5
            signals.append(
                FrictionSignal(
                    code="SKILL_TOOL_FAILURE",
                    category="skill_friction",
                    weight=round(w, 2),
                    description=f"Skill '{sname}' was active during {cnt} failed tool execution(s).",
                    target_type="skill",
                    target_name=sname,
                    evidence_count=cnt,
                )
            )

    for sname, cnt in corrections_after_skill.items():
        if cnt >= 1:
            w = float(weights.get("skill_invoked_with_corrections", 3.5)) * min(cnt, 3) / 1.5
            signals.append(
                FrictionSignal(
                    code="SKILL_USER_CORRECTION",
                    category="skill_friction",
                    weight=round(w, 2),
                    description=f"User issued {cnt} steering correction(s) after skill '{sname}' was invoked.",
                    target_type="skill",
                    target_name=sname,
                    evidence_count=cnt,
                )
            )

    # 2. Agent friction signals
    for aname, cnt in failures_after_agent.items():
        if cnt >= 1:
            w = float(weights.get("agent_invoked_with_failure", 3.5)) * min(cnt, 3) / 1.5
            signals.append(
                FrictionSignal(
                    code="AGENT_TOOL_FAILURE",
                    category="agent_friction",
                    weight=round(w, 2),
                    description=f"Agent '{aname}' encountered {cnt} failed tool execution(s).",
                    target_type="agent",
                    target_name=aname,
                    evidence_count=cnt,
                )
            )

    skill_friction_counts: Counter[str] = Counter()
    for sname, cnt in failures_after_skill.items():
        skill_friction_counts[sname] += cnt
    for sname, cnt in corrections_after_skill.items():
        skill_friction_counts[sname] += cnt

    primary_skill = (
        skill_friction_counts.most_common(1)[0][0]
        if skill_friction_counts
        else (skills_invoked[-1] if skills_invoked else "")
    )
    primary_agent = (
        failures_after_agent.most_common(1)[0][0]
        if failures_after_agent
        else (agents_invoked[-1] if agents_invoked else "")
    )
    default_type = "skill" if primary_skill else ("agent" if primary_agent else "general")
    default_name = primary_skill if primary_skill else primary_agent

    # 3. Repeated tool failures
    total_tool_failures = sum(failed_tools.values())
    if total_tool_failures >= 2:
        top_tool, top_cnt = failed_tools.most_common(1)[0]
        w = float(weights.get("repeated_tool_failure", 2.5)) * min(total_tool_failures, 6) / 2.0
        signals.append(
            FrictionSignal(
                code="REPEATED_TOOL_FAILURE",
                category="tool_loop",
                weight=round(w, 2),
                description=f"{total_tool_failures} tool failure(s) detected (most frequent: {top_tool} x{top_cnt}).",
                target_type=default_type,
                target_name=default_name,
                evidence_count=total_tool_failures,
            )
        )

    # 4. Build / test / lint retry loops
    if build_cmd_failures >= 2:
        w = float(weights.get("build_test_retry_loop", 3.0)) * min(build_cmd_failures, 4) / 2.0
        signals.append(
            FrictionSignal(
                code="BUILD_TEST_RETRY_LOOP",
                category="build_test_loop",
                weight=round(w, 2),
                description=f"Repeated build/test/lint command failure loop ({build_cmd_failures} failed runs).",
                target_type=default_type,
                target_name=default_name,
                evidence_count=build_cmd_failures,
            )
        )

    # 5. Profile-specific error patterns
    for ename, cnt in error_hits.items():
        w = error_weights.get(ename, 1.5) * (1.0 + 0.35 * min(cnt - 1, 3))
        signals.append(
            FrictionSignal(
                code=f"ERROR_{ename.upper()}",
                category="domain_error",
                weight=round(w, 2),
                description=f"Detected recurring error pattern '{ename}' ({cnt}x).",
                target_type=default_type,
                target_name=default_name,
                evidence_count=cnt,
            )
        )

    # 6. Context compaction overload (progressive disclosure indicator)
    if compaction_count >= 1:
        w = float(weights.get("context_compaction", 2.5)) * min(compaction_count, 3)
        signals.append(
            FrictionSignal(
                code="CONTEXT_COMPACTION_OVERLOAD",
                category="context_bloat",
                weight=round(w, 2),
                description=(
                    f"Session triggered {compaction_count} context compaction(s); "
                    "active skill/agent instructions may be overly verbose."
                ),
                target_type=default_type,
                target_name=default_name,
                evidence_count=compaction_count,
            )
        )

    # 7. User corrections (even without explicit skill)
    if user_correction_count >= 1 and not corrections_after_skill:
        w = float(weights.get("user_correction_turn", 1.8)) * min(user_correction_count, 4)
        signals.append(
            FrictionSignal(
                code="USER_CORRECTION_LOOP",
                category="steering_friction",
                weight=round(w, 2),
                description=f"User issued {user_correction_count} explicit correction/re-steering turn(s).",
                target_type="agent" if primary_agent else "general",
                target_name=primary_agent,
                evidence_count=user_correction_count,
            )
        )

    # 8. Permission denials
    if permission_denials >= 2:
        w = float(weights.get("permission_denied_loop", 1.5)) * min(permission_denials, 3)
        signals.append(
            FrictionSignal(
                code="PERMISSION_DENIED_LOOP",
                category="tool_misalignment",
                weight=round(w, 2),
                description=f"{permission_denials} tool permission request(s) were denied by the user.",
                evidence_count=permission_denials,
            )
        )

    # 9. Missing skill opportunity (friction + clear task tags + no skill invoked)
    top_tags = [tag for tag, _ in task_tag_hits.most_common(3)]
    if not skills_invoked and top_tags and (total_tool_failures >= 1 or user_correction_count >= 1):
        w = float(weights.get("missing_skill_opportunity", 2.0))
        signals.append(
            FrictionSignal(
                code="MISSING_SKILL_OPPORTUNITY",
                category="skill_gap",
                weight=round(w, 2),
                description=(
                    f"Friction observed on recurring task area '{top_tags[0]}' with no skill invoked."
                ),
                target_type="missing_skill",
                target_name=top_tags[0],
                evidence_count=1,
            )
        )

    total_score = round(sum(s.weight for s in signals), 2)
    if total_score >= float(thresholds.get("high", 8.0)):
        priority = "high"
    elif total_score >= float(thresholds.get("medium", 4.0)):
        priority = "medium"
    elif total_score >= float(thresholds.get("low", 1.5)):
        priority = "low"
    else:
        priority = "none"

    inferred_domain = top_tags[0] if top_tags else str(profile.get("name", "general"))

    return FrictionScore(
        session_id=session.meta.session_id,
        total_score=total_score,
        priority=priority,
        skills_invoked=skills_invoked,
        agents_invoked=agents_invoked,
        failed_tools=dict(failed_tools),
        compaction_count=compaction_count,
        user_correction_count=user_correction_count,
        signals=signals,
        inferred_domain=inferred_domain,
        inferred_task_tags=top_tags,
    )


def resolve_primary_target(score: FrictionScore) -> tuple[str, str]:
    """Choose the primary improvement target `(target_type, target_name)` ranked by friction weight."""
    direct_weights: Counter[tuple[str, str]] = Counter()
    all_weights: Counter[tuple[str, str]] = Counter()
    for sig in score.signals:
        if sig.target_type in ("skill", "agent") and sig.target_name:
            key = (sig.target_type, sig.target_name)
            all_weights[key] += sig.weight
            if sig.category in ("skill_friction", "agent_friction"):
                direct_weights[key] += sig.weight

    if direct_weights:
        return direct_weights.most_common(1)[0][0]
    if all_weights:
        return all_weights.most_common(1)[0][0]
    if score.skills_invoked:
        return "skill", score.skills_invoked[0]
    if score.agents_invoked:
        return "agent", score.agents_invoked[0]
    for sig in score.signals:
        if sig.target_type == "missing_skill" and sig.target_name:
            return "missing_skill", sig.target_name
    if score.inferred_task_tags:
        return "missing_skill", score.inferred_task_tags[0]
    return "general", "general-workflow"
