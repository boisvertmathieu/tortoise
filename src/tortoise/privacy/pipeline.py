"""Orchestrator for the 4-layer local privacy & anonymization pipeline."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import Any

from tortoise.models import RedactionHit, RedactionReport, SessionCondensate
from tortoise.privacy.layer1_secrets import redact_secrets
from tortoise.privacy.layer2_pii import PIIRedactor
from tortoise.privacy.layer3_policy import SessionlessPolicyRedactor
from tortoise.privacy.layer4_verify import defang_prompt_injections, verify_post_redaction


class PrivacyPipeline:
    """Executes Layers 1 -> 2 -> 3 -> 4 sequentially with fail-closed verification."""

    def __init__(self, policy: dict[str, Any]) -> None:
        self.policy = policy
        self.pii_redactor = PIIRedactor(policy)

    def sanitize_text(
        self,
        text: str,
        location: str = "text",
        policy_redactor: SessionlessPolicyRedactor | None = None,
        defang_injections: bool | None = None,
    ) -> tuple[str, RedactionReport]:
        """Sanitize a single string through all 4 privacy layers."""
        l3 = policy_redactor or SessionlessPolicyRedactor(self.policy)
        all_hits: list[RedactionHit] = []
        engines_used: list[str] = []
        missing_required: list[str] = []

        # Layer 1: Secrets
        t1, h1, e1, m1 = redact_secrets(text, self.policy, location=location)
        all_hits.extend(h1)
        engines_used.extend(e1)
        missing_required.extend(m1)

        # Layer 2: Structured & contextual bilingual PII
        t2, h2, e2, m2 = self.pii_redactor.redact(t1, location=location)
        all_hits.extend(h2)
        engines_used.extend(e2)
        missing_required.extend(m2)

        # Layer 3: Organization topology, paths, namespaces, stacktrace allow-list
        t3, h3 = l3.redact(t2, location=location)
        all_hits.extend(h3)
        engines_used.append("policy_topology")

        # Prompt-injection defanging
        defang_enabled = (
            defang_injections
            if defang_injections is not None
            else bool(self.policy.get("verification", {}).get("defang_prompt_injections", True))
        )
        injection_warnings: list[str] = []
        t4 = t3
        if defang_enabled:
            t4, injection_warnings = defang_prompt_injections(t3)

        # Layer 4: Independent fail-closed post-redaction verifier
        passed, quarantined, h4, reasons = verify_post_redaction(
            t4,
            all_hits,
            sorted(set(missing_required)),
            self.policy,
            location=location,
        )
        all_hits.extend(h4)
        engines_used.append("layer4_fail_closed")

        report = _build_report(
            passed=passed,
            quarantined=quarantined,
            engines_used=engines_used,
            missing_required=missing_required,
            hits=all_hits,
            quarantine_reasons=reasons,
            injection_warnings=injection_warnings,
        )
        return t4, report

    def sanitize_condensate(
        self,
        condensate: SessionCondensate,
        policy_redactor: SessionlessPolicyRedactor | None = None,
    ) -> tuple[SessionCondensate, RedactionReport]:
        """Sanitize every textual field of a SessionCondensate while sharing per-bundle pseudonyms."""
        l3 = policy_redactor or SessionlessPolicyRedactor(self.policy)
        all_hits: list[RedactionHit] = []
        all_engines: list[str] = []
        all_missing: list[str] = []
        all_reasons: list[str] = []
        all_injections: list[str] = []
        overall_passed = True
        overall_quarantined = False

        def _clean(value: str, loc: str) -> str:
            nonlocal overall_passed, overall_quarantined
            if not value:
                return ""
            sanitized, rep = self.sanitize_text(value, location=loc, policy_redactor=l3)
            all_hits.extend(rep.hits)
            all_engines.extend(rep.engines_used)
            all_missing.extend(rep.missing_required_engines)
            all_reasons.extend(rep.quarantine_reasons)
            all_injections.extend(rep.prompt_injection_warnings)
            if not rep.passed:
                overall_passed = False
            if rep.quarantined:
                overall_quarantined = True
            return sanitized

        clean_target_name = _clean(condensate.target_name, "target_name")
        clean_domain = _clean(condensate.inferred_domain, "inferred_domain")
        clean_skills = [
            _clean(s, f"skill_invoked[{i}]")
            for i, s in enumerate(condensate.skills_invoked)
        ]
        clean_agents = [
            _clean(a, f"agent_invoked[{i}]")
            for i, a in enumerate(condensate.agents_invoked)
        ]
        clean_summary = _clean(condensate.context_summary, "context_summary")
        clean_cmds = [
            _clean(cmd, f"failed_command[{i}]")
            for i, cmd in enumerate(condensate.failed_commands)
        ]
        clean_errors = [
            _clean(err, f"error_signature[{i}]")
            for i, err in enumerate(condensate.error_signatures)
        ]
        clean_corrections = [
            _clean(msg, f"user_correction[{i}]")
            for i, msg in enumerate(condensate.user_corrections)
        ]
        clean_signals = []
        for idx, sig in enumerate(condensate.signals):
            sig_copy = dict(sig)
            sig_copy["description"] = _clean(
                str(sig.get("description", "")), f"signal[{idx}]"
            )
            clean_signals.append(sig_copy)

        sanitized_condensate = replace(
            condensate,
            target_name=clean_target_name,
            inferred_domain=clean_domain,
            skills_invoked=clean_skills,
            agents_invoked=clean_agents,
            context_summary=clean_summary,
            failed_commands=clean_cmds,
            error_signatures=clean_errors,
            user_corrections=clean_corrections,
            signals=clean_signals,
        )
        report = _build_report(
            passed=overall_passed,
            quarantined=overall_quarantined,
            engines_used=all_engines,
            missing_required=all_missing,
            hits=all_hits,
            quarantine_reasons=all_reasons,
            injection_warnings=all_injections,
        )
        return sanitized_condensate, report


def _build_report(
    passed: bool,
    quarantined: bool,
    engines_used: list[str],
    missing_required: list[str],
    hits: list[RedactionHit],
    quarantine_reasons: list[str],
    injection_warnings: list[str],
) -> RedactionReport:
    layer_counts = Counter(h.layer for h in hits)
    entity_counts = Counter(h.entity_type for h in hits)
    return RedactionReport(
        passed=passed,
        quarantined=quarantined,
        engines_used=sorted(set(engines_used)),
        missing_required_engines=sorted(set(missing_required)),
        hits=hits,
        quarantine_reasons=sorted(set(quarantine_reasons)),
        prompt_injection_warnings=sorted(set(injection_warnings)),
        counts_by_layer=dict(layer_counts),
        counts_by_entity=dict(entity_counts),
    )
