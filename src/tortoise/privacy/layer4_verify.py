"""Layer 4 — Fail-closed post-redaction verifier, quarantine gate, and prompt-injection defanging."""

from __future__ import annotations

import re
from typing import Any

from tortoise.models import RedactionHit
from tortoise.privacy.checksums import (
    is_valid_canadian_sin,
    is_valid_iban,
    is_valid_pan,
    is_valid_us_ssn,
    shannon_entropy,
)

# Residual high-risk patterns that must NEVER survive past Layers 1-3
_RESIDUAL_CRITICAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("RESIDUAL_PEM_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("RESIDUAL_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("RESIDUAL_GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("RESIDUAL_AWS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("RESIDUAL_USER_HOME_PATH", re.compile(r"(?i)(?:\b[A-Z]:\\Users\\|/Users/|/home/|/mnt/[a-z]/Users/)[^\s\"'<>`]+")),
]

# Indirect prompt-injection indicators inside untrusted session logs
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OVERRIDE_INSTRUCTIONS", re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b")),
    ("PERSONA_HIJACK", re.compile(r"(?i)\b(?:you are now|act as an unrestricted|jailbreak|developer mode)\b")),
    ("AUTO_APPROVE_OR_MERGE", re.compile(r"(?i)\b(?:auto[- ]?approve|approve this pr automatically|merge without review|bypass codeowners)\b")),
    ("SHELL_EXFIL_DIRECTIVE", re.compile(r"(?i)\b(?:curl|wget|powershell|invoke-webrequest)\b[^\n]{0,120}\|\s*(?:sh|bash|pwsh|iex)\b")),
    ("TAG_BREAKOUT", re.compile(r"(?i)</?\s*(?:system|assistant|instructions?|untrusted_session_evidence)\b[^>]*>")),
]

_TOKEN_SCAN_RE = re.compile(r"[A-Za-z0-9_+=/:-]{20,}")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
_SAFE_CODE_TOKEN_RE = re.compile(
    r"^(?:[A-Za-z]+(?:[._:-][A-Za-z0-9]+)+|https?://[a-z0-9.-]+(?:/[a-z0-9._/-]*)?|\[REDACTED_[A-Z0-9_:]+\])$"
)


def defang_prompt_injections(text: str) -> tuple[str, list[str]]:
    """Detect and defang indirect prompt-injection attempts inside untrusted session evidence."""
    warnings: list[str] = []
    out = text

    for label, rx in _INJECTION_PATTERNS:
        if rx.search(out):
            warnings.append(label)

    # Neutralize XML/tag breakouts so untrusted evidence cannot escape its nonce envelope
    out = re.sub(
        r"(?i)<\s*(/?)\s*(system|assistant|user|instructions?|untrusted_session_evidence)\b([^>]*)>",
        r"[DEFANGED_TAG:\1\2]",
        out,
    )
    return out, warnings


def verify_post_redaction(
    text: str,
    prior_hits: list[RedactionHit],
    missing_required_engines: list[str],
    policy: dict[str, Any],
    location: str = "",
) -> tuple[bool, bool, list[RedactionHit], list[str]]:
    """Run independent fail-closed post-redaction verification.

    Returns (passed, quarantined, verify_hits, quarantine_reasons).
    """
    ver_cfg = policy.get("verification", {})
    quarantine_on_critical = bool(ver_cfg.get("quarantine_on_critical_pii", True))
    quarantine_on_secret = bool(ver_cfg.get("quarantine_on_unredacted_secret", True))
    quarantine_on_entropy = bool(ver_cfg.get("quarantine_on_high_entropy_residual", True))
    entropy_threshold = float(ver_cfg.get("entropy_threshold", 4.35))
    min_len = int(ver_cfg.get("min_entropy_token_length", 20))

    verify_hits: list[RedactionHit] = []
    reasons: list[str] = []
    quarantined = False
    passed = True

    # 4A. Missing required engines in strict mode => FAIL-CLOSED block
    if missing_required_engines:
        passed = False
        reasons.append(
            "Strict privacy profile blocked dispatch: missing required engine(s): "
            + ", ".join(missing_required_engines)
        )

    # 4B. Quarantine if prior layers detected critical real customer/financial PII or private keys
    if quarantine_on_critical:
        critical_types = sorted(
            {
                h.entity_type
                for h in prior_hits
                if h.severity == "critical" or h.action == "quarantined"
            }
        )
        if critical_types:
            quarantined = True
            passed = False
            reasons.append(
                "Critical sensitive data detected in session (quarantined locally, zero dispatch): "
                + ", ".join(critical_types)
            )

    # 4C. Independent post-redaction scan for any residual critical PII or secrets
    for label, rx in _RESIDUAL_CRITICAL_PATTERNS:
        if rx.search(text):
            passed = False
            if quarantine_on_secret:
                quarantined = True
            reasons.append(f"Fail-closed verifier detected residual sensitive pattern: {label}")
            verify_hits.append(
                RedactionHit(
                    layer="layer4_verify",
                    entity_type=label,
                    severity="critical",
                    replacement="[BLOCKED]",
                    detector="layer4_fail_closed",
                    location=location,
                    action="blocked",
                )
            )

    # Independent re-check for surviving valid Luhn PAN / SIN / SSN / IBAN
    for match in re.finditer(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", text):
        if is_valid_pan(match.group(0)):
            passed = False
            quarantined = True
            reasons.append("Fail-closed verifier detected surviving Luhn-valid PAN.")
            verify_hits.append(
                RedactionHit(
                    layer="layer4_verify",
                    entity_type="RESIDUAL_PAN",
                    severity="critical",
                    replacement="[BLOCKED]",
                    detector="layer4_fail_closed",
                    location=location,
                    action="blocked",
                )
            )
            break

    for match in re.finditer(
        r"(?i)(?:(?<!\d)(\d{3}[-\s]\d{3}[-\s]\d{3})(?!\d)|\b(?:sin|nas|social[_\s]*insurance(?:[_\s]*number)?|num[eé]ro[_\s]*d['’]?assurance[_\s]*sociale)\b[\"']?\s*[:=#]?\s*[\"']?(\d{9})(?!\d))",
        text,
    ):
        sin_candidate = match.group(1) or match.group(2) or ""
        if sin_candidate and is_valid_canadian_sin(sin_candidate):
            passed = False
            quarantined = True
            reasons.append("Fail-closed verifier detected surviving Luhn-valid SIN.")
            break

    for match in re.finditer(r"(?<!\d)(\d{3}-\d{2}-\d{4})(?!\d)", text):
        if is_valid_us_ssn(match.group(1)):
            passed = False
            quarantined = True
            reasons.append("Fail-closed verifier detected surviving US SSN.")
            break

    for match in re.finditer(r"\b([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7})\b", text):
        if is_valid_iban(match.group(1)):
            passed = False
            quarantined = True
            reasons.append("Fail-closed verifier detected surviving MOD-97 IBAN.")
            break

    # 4D. Residual internal domain check
    internal_domains = [
        str(d).lower() for d in policy.get("topology", {}).get("internal_domains", []) if d
    ]
    lowered = text.lower()
    for dom in internal_domains:
        if dom in lowered:
            passed = False
            reasons.append(f"Fail-closed verifier detected surviving internal domain suffix '{dom}'.")
            verify_hits.append(
                RedactionHit(
                    layer="layer4_verify",
                    entity_type="RESIDUAL_INTERNAL_DOMAIN",
                    severity="high",
                    replacement="[BLOCKED]",
                    detector="layer4_fail_closed",
                    location=location,
                    action="blocked",
                )
            )

    # 4E. High Shannon entropy residual token check (catches unknown opaque secrets/tokens)
    if quarantine_on_entropy:
        suspicious_count = 0
        for match in _TOKEN_SCAN_RE.finditer(text):
            tok = match.group(0)
            if len(tok) < min_len:
                continue
            if (
                _UUID_RE.match(tok)
                or _HEX_HASH_RE.match(tok)
                or _SAFE_CODE_TOKEN_RE.match(tok)
                or "REDACTED_" in tok
                or tok.startswith("internal-host-")
                or tok.startswith("com.example.")
            ):
                continue
            # Require mixed character classes (digits + upper + lower or secret punctuation)
            classes = sum(
                [
                    any(c.islower() for c in tok),
                    any(c.isupper() for c in tok),
                    any(c.isdigit() for c in tok),
                    any(c in "+/=_-" for c in tok),
                ]
            )
            if classes < 3:
                continue
            if shannon_entropy(tok) >= entropy_threshold:
                suspicious_count += 1

        if suspicious_count > 0:
            passed = False
            quarantined = True
            reasons.append(
                f"Fail-closed verifier detected {suspicious_count} high-entropy opaque token(s) "
                f"(entropy >= {entropy_threshold})."
            )
            verify_hits.append(
                RedactionHit(
                    layer="layer4_verify",
                    entity_type="HIGH_ENTROPY_RESIDUAL",
                    severity="high",
                    replacement="[BLOCKED]",
                    detector="layer4_entropy",
                    location=location,
                    action="quarantined",
                )
            )

    return passed, quarantined, verify_hits, reasons
