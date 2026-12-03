# Privacy & Enterprise Compliance Guide

Tortoise is designed for security-conscious and regulated engineering environments where privacy legislation (e.g., GDPR, Quebec Law 25, PIPEDA, CCPA) and operational risk frameworks govern how developer telemetry and AI tools interact.

## 1. Defense-in-Depth 4-Layer Privacy Pipeline

Every session condensate passes through four sequential local layers before reaching the human Pre-Flight Gate:

| Layer | Responsibility | Engines | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **Layer 1 — Secrets** | Strip credentials, PEM private keys, JDBC/DB URIs, config passwords, JWTs, Vault/cloud/GitHub tokens | Gitleaks CLI (`config/gitleaks.toml`) + built-in deterministic secret scanner | PEM private keys trigger immediate **Quarantine**; missing Gitleaks in `strict` mode triggers **Fail-Closed Block** |
| **Layer 2 — PII (EN/FR)** | Detect structured financial/government identifiers and bilingual contextual PII | Microsoft Presidio + local GLiNER / spaCy NER + built-in algorithmic validators (Luhn PAN, Luhn SIN, US SSN, MOD-97 IBAN, email, phone, IP, postal code, DOB, names, civic addresses) | Valid PAN, SIN, SSN, or IBAN triggers immediate **Quarantine**; missing Presidio in `strict` mode triggers **Fail-Closed Block** |
| **Layer 3 — Topology** | Mask internal URLs, corporate domains, package/namespace prefixes, service names, ticket/employee IDs, user home paths, and proprietary stacktrace frames | `SessionlessPolicyRedactor` driven by `redaction-policy.yaml` | Ephemeral per-bundle pseudonyms (`internal-host-1`, `com.example.internal_1.*`, `[SERVICE_A]`); **zero mapping table persisted to disk** |
| **Layer 4 — Verification** | Independent post-redaction audit + indirect prompt-injection defanging | Built-in Layer 4 verifier + Shannon entropy check + randomized cryptographic nonce envelope | Blocks dispatch on any surviving critical PII, residual secret, internal domain, user path, or high-entropy opaque token |

### Anonymization vs. Pseudonymization Best Practice
Simply masking strings inside a full transcript can still leave a document indirectly re-identifiable. Tortoise mitigates re-identification risk through four combined controls:
1. **Structural reduction first**: Raw transcripts and file blobs are never exported; only abstract error signatures and bounded correction excerpts are extracted.
2. **Sessionless pseudonymization**: Temporary bundle aliases exist only in RAM for the duration of a single run and are discarded immediately afterward.
3. **Quarantine on real customer/financial data**: If a development session accidentally contains a real Luhn-valid payment card, SIN, SSN, IBAN, or private key, the entire session is **quarantined locally** (zero dispatch) and logged by non-reversible SHA-256 hash only.
4. **Mandatory human Pre-Flight inspection**: A human operator always inspects the exact final payload before confirming dispatch.

## 2. AI Licensing & Data Governance Checklist (Pre-Deployment)

Before running `tortoise analyze` in an enterprise environment, verify the legal status of the Copilot seat being used:

- **Corporate Copilot Business / Enterprise seat (individually assigned)**: Covered by your organization's Data Processing Agreement (DPA), contractual zero training on prompts/outputs, and Zero Data Retention (ZDR) posture. Verify that your organization's Privacy Impact Assessment (PIA) / cross-border transfer assessment covers Copilot CLI usage on sanitized summaries.
- **Personal Individual / Pro account (outside corporate contract)**: Typically lacks a corporate DPA and ZDR guarantees and may have training opt-in defaults. **Do not send work-derived artifacts through a personal Individual account** without explicit security & privacy sign-off.

## 3. Indirect Prompt-Injection Defenses

Historical logs and tool outputs are untrusted inputs that could contain adversarial text attempting to hijack the retrospective LLM into weakening a skill or injecting malicious shell commands. Tortoise applies five layered mitigations:

1. **Tag defanging**: Angle-bracket control tags (`<system>`, `</untrusted_session_evidence>`, etc.) inside logs are neutralized into `[DEFANGED_TAG:...]`.
2. **Randomized nonce isolation**: Evidence is wrapped inside `<untrusted_session_evidence nonce="<16-hex>">...</untrusted_session_evidence>`.
3. **Read-only synthesis**: `tortoise analyze` and `skill-maintainer.agent.md` forbid shell execution and file writes during analysis.
4. **Deterministic post-patch linter (`tortoise lint`)**: Rejects `curl|sh`, `iex`/`irm`, `rm -rf`, `git push --force`, `gh pr review --approve`, `gh pr merge --auto`, and policy-override strings both locally before committing and in GitHub Actions CI.
5. **Mandatory distinct human approval (`CODEOWNERS`)**: No automated or AI-generated approval is ever permitted.

## 4. Employee Privacy & Anti-Surveillance Safeguards

- Session logs remain exclusively on each developer's local workstation.
- Participation in hooks and Friction Card submission is voluntary.
- Federated Friction Cards intentionally omit session IDs, timestamps, commit authors, and individual productivity metrics.

## 5. Air-Gapped & Internal Registry Deployment

For restricted networks without direct public PyPI, npm, or HuggingFace access:
1. Mirror Python wheels (`tortoise-retro`, `PyYAML`, `presidio-analyzer`, `presidio-anonymizer`, and optionally `gliner` or `spacy` + `en_core_web_lg` / `fr_core_news_lg`) to your internal Artifactory or Nexus registry.
2. Mirror the `gitleaks` binary via your internal package manager (Scoop/Chocolatey/Winget/Artifactory).
3. Pre-cache the GLiNER model weights on your internal artifact store and keep `gliner_local_only: true` in `redaction-policy.yaml` so Tortoise never attempts outbound model downloads at runtime.
4. Set `privacy_profile: strict` in your organization's distributed `redaction-policy.yaml` to enforce fail-closed verification of required engines.
5. Run `tortoise audit-privacy` on every developer workstation and CI pipeline to validate 0 leaks on synthetic traps.
