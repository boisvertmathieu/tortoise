"""Tests for the 4-layer local privacy pipeline, checksums, strict mode, and quarantine."""

from __future__ import annotations

import unittest

from tortoise.bundler import build_sanitized_bundle
from tortoise.config import load_policy
from tortoise.models import SessionCondensate
from tortoise.preflight import run_preflight_gate
from tortoise.privacy.checksums import (
    is_valid_canadian_sin,
    is_valid_iban,
    is_valid_pan,
    is_valid_us_ssn,
    luhn_is_valid,
    shannon_entropy,
)
from tortoise.privacy.pipeline import PrivacyPipeline
from tortoise.privacy.redteam import run_redteam_audit


class TestChecksums(unittest.TestCase):
    def test_luhn_and_pan(self) -> None:
        self.assertTrue(luhn_is_valid("4532015112830366"))
        self.assertTrue(is_valid_pan("4532-0151-1283-0366"))
        self.assertTrue(is_valid_pan("2221-0012-3412-3450"))  # Mastercard 2-series
        self.assertFalse(is_valid_pan("20261203095114"))  # Timestamp must not match PAN
        self.assertFalse(is_valid_pan("4532-0151-1283-0367"))
        self.assertFalse(is_valid_pan("0000-0000-0000-0000"))

    def test_canadian_sin_and_us_ssn(self) -> None:
        self.assertTrue(is_valid_canadian_sin("046-454-286"))
        self.assertFalse(is_valid_canadian_sin("046-454-287"))
        self.assertTrue(is_valid_us_ssn("123-45-6789"))
        self.assertFalse(is_valid_us_ssn("000-45-6789"))
        self.assertFalse(is_valid_us_ssn("666-45-6789"))

    def test_iban_mod97(self) -> None:
        self.assertTrue(is_valid_iban("DE89 3704 0044 0532 0130 00"))
        self.assertFalse(is_valid_iban("DE89 3704 0044 0532 0130 01"))

    def test_shannon_entropy(self) -> None:
        self.assertLess(shannon_entropy("aaaaaaaaaaaa"), 1.0)
        self.assertGreater(shannon_entropy("X9kP2mQ8vR5tW1yZ7cB4nL6hJ3fD0sA9"), 4.3)


class TestPrivacyPipeline(unittest.TestCase):
    def test_full_redteam_audit_passes(self) -> None:
        policy = load_policy()
        all_ok, results = run_redteam_audit(policy)
        failed = [r for r in results if not r["passed"]]
        self.assertTrue(all_ok, f"Red-team failures: {failed}")
        self.assertGreaterEqual(len(results), 11)

    def test_strict_mode_fails_closed_when_required_engines_missing(self) -> None:
        policy = load_policy()
        policy["privacy_profile"] = "strict"
        policy["engines"]["require_gitleaks"] = True
        policy["engines"]["gitleaks_binary"] = "nonexistent-gitleaks-binary-xyz"
        policy["engines"]["require_presidio"] = True

        pipeline = PrivacyPipeline(policy)
        _, report = pipeline.sanitize_text("Harmless build retry error.", location="test")
        self.assertFalse(report.passed)
        self.assertTrue(len(report.missing_required_engines) >= 1)

    def test_bundle_excludes_quarantined_session_and_keeps_clean_session(self) -> None:
        policy = load_policy()
        clean_c = SessionCondensate(
            session_id_hash="clean1111111",
            raw_session_id="sess-clean",
            target_type="skill",
            target_name="api-review",
            friction_score=8.0,
            inferred_domain="api-design",
            skills_invoked=["api-review"],
            user_corrections=["No, please also check idempotency keys on POST handlers."],
            context_summary="Reviewing REST endpoint guidelines on https://jira.corp.local/browse/PROJ-123",
        )
        tainted_c = SessionCondensate(
            session_id_hash="taint2222222",
            raw_session_id="sess-tainted",
            target_type="skill",
            target_name="api-review",
            friction_score=9.0,
            inferred_domain="api-design",
            skills_invoked=["api-review"],
            error_signatures=["Rejected card 4532-0151-1283-0366 in checkout handler"],
            context_summary="Debugging payment error",
        )

        bundle = build_sanitized_bundle(
            target_type="skill",
            target_name="api-review",
            condensates=[tainted_c, clean_c],
            policy=policy,
        )
        self.assertTrue(bundle.report.passed)
        self.assertEqual(bundle.session_count, 1)
        self.assertEqual(bundle.quarantined_session_count, 1)
        self.assertEqual(bundle.included_session_ids, ["sess-clean"])
        self.assertEqual(bundle.quarantined_session_ids, ["sess-tainted"])
        self.assertNotIn("4532-0151-1283-0366", bundle.markdown)
        self.assertNotIn("taint2222222", bundle.markdown)
        self.assertNotIn("jira.corp.local", bundle.markdown)
        self.assertIn("https://internal-host-1/", bundle.markdown)
        self.assertIn(f'<untrusted_session_evidence nonce="{bundle.nonce}">', bundle.markdown)

    def test_preflight_gate_blocks_failed_bundle_even_if_user_says_yes(self) -> None:
        policy = load_policy()
        tainted_only = SessionCondensate(
            session_id_hash="only11111111",
            raw_session_id="sess-only-tainted",
            target_type="skill",
            target_name="checkout",
            friction_score=7.0,
            inferred_domain="general",
            error_signatures=["NAS: 046-454-286"],
        )
        bundle = build_sanitized_bundle("skill", "checkout", [tainted_only], policy)
        self.assertFalse(bundle.report.passed)
        approved = run_preflight_gate(bundle, input_fn=lambda _: "y", show_full_bundle=False)
        self.assertFalse(approved)

    def test_condensate_metadata_and_additive_policy_merge(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            custom_pol = Path(tmp) / "custom-policy.yaml"
            custom_pol.write_text(
                """
version: 1
topology:
  internal_domains:
    - ".custom.corp"
  internal_service_names:
    - "secret-core-svc"
custom_patterns:
  - name: CUSTOM_REF
    pattern: "\\\\bCREF-[0-9]{4}\\\\b"
    replacement: "[CUSTOM_REF]"
    severity: medium
""",
                encoding="utf-8",
            )
            merged = load_policy(custom_pol)
            # Bundled defaults remain intact alongside custom additions
            self.assertIn(".corp.local", merged["topology"]["internal_domains"])
            self.assertIn(".custom.corp", merged["topology"]["internal_domains"])
            pattern_names = {p["name"] for p in merged["custom_patterns"]}
            self.assertIn("TICKET_ID", pattern_names)
            self.assertIn("CUSTOM_REF", pattern_names)

            cond = SessionCondensate(
                session_id_hash="meta11112222",
                raw_session_id="sess-meta",
                target_type="skill",
                target_name="secret-core-svc",
                friction_score=6.0,
                inferred_domain="api-design",
                skills_invoked=["secret-core-svc"],
                user_corrections=["Check CREF-1234 on host.custom.corp"],
            )
            bundle = build_sanitized_bundle("skill", "secret-core-svc", [cond], merged)
            self.assertTrue(bundle.report.passed)
            self.assertNotIn("secret-core-svc", bundle.markdown)
            self.assertNotIn("CREF-1234", bundle.markdown)
            self.assertNotIn("host.custom.corp", bundle.markdown)
            self.assertIn("[SERVICE_A]", bundle.markdown)
            self.assertIn("[CUSTOM_REF]", bundle.markdown)


if __name__ == "__main__":
    unittest.main()
