# Enterprise Rollout Playbook (Phase 0 to Phase 3)

This guide outlines a progressive, low-risk path to adopt Tortoise from a single workstation to an entire engineering organization.

## Phase 0 — Governance & Security Alignment (Week 0)

Before analyzing real developer sessions:
1. **Confirm Copilot licensing**: Verify developers use organization-managed Copilot Business/Enterprise seats covered by your corporate DPA and ZDR policy.
2. **Privacy & Security sign-off**: Share [docs/privacy-and-compliance.md](privacy-and-compliance.md) with your Privacy Office and Application Security team to confirm the local-first, zero-centralized-transcript boundary.
3. **Customize `redaction-policy.yaml`**: Copy `config/redaction-policy.example.yaml`, set `privacy_profile: strict`, and populate:
   - `topology.internal_domains`
   - `topology.internal_host_keywords`
   - `topology.internal_package_prefixes`
   - `custom_patterns` (internal ticket prefixes, employee IDs, account reference formats)
4. **Mirror dependencies internally**: Publish Gitleaks, Presidio, optional GLiNER/spaCy models, Promptfoo, and Tortoise wheels to your internal artifact registry (Artifactory / Nexus).

## Phase 1 — Solo MVP: Past Sessions to Draft PR (Weeks 1–3)

Start with one developer (the workflow champion) on their own local sessions:
1. Install Tortoise and verify setup:
   ```bash
   tortoise doctor
   tortoise audit-privacy
   ```
2. Run zero-token discovery on the past 30 days of sessions:
   ```bash
   tortoise scan --since 30d
   ```
3. Generate sanitized bundles locally and review redaction reports carefully:
   ```bash
   tortoise bundle --since 30d --min-score 2.0
   ```
4. Pick 2–3 high-priority skills or agents in your central repository, run `tortoise analyze --target <name> --target-file <path>`, inspect the Pre-Flight preview, and open your first human-reviewed Draft PR with `tortoise propose`.
5. Tune your custom friction profile (if needed) and `redaction-policy.yaml` based on real findings.

## Phase 2 — Ongoing Capture & Measurable Non-Regression (Weeks 4–6)

1. **Install the 0-token `sessionEnd` hook**:
   ```bash
   tortoise install-hooks
   ```
   Future sessions are scored automatically at session close without spending any LLM tokens.
2. **Add synthetic Promptfoo evaluations** in your central skills repository:
   - Copy `evals/providers/copilot-cli-provider.mjs` (or `.py`), `evals/promptfooconfig.yaml`, and `evals/scripts/compare-eval.py`.
   - Author 5–10 **100% synthetic** test scenarios per critical skill or agent.
   - Attach before/after evaluation tables to Draft PRs using `tortoise propose --eval-report`.
3. **Enable zero-LLM CI linting** in your central skills repository:
   - Copy `.github/workflows/skills-security-lint.yml` and `config/gitleaks.toml`.
   - Enforce `.github/CODEOWNERS` and GitHub Branch Protection (`>= 1` distinct human approving review, dismiss stale approvals, no automated/bot merge).

## Phase 3 — Federated Team Adoption (Weeks 7–10)

1. **Publish the plugin & templates** in your central skills repository:
   - Add `.github/ISSUE_TEMPLATE/friction-card.yml` and `.github/PULL_REQUEST_TEMPLATE.md`.
   - Distribute `skill-improver`, `skill-maintainer.agent.md`, and optional hooks via your internal Copilot plugin marketplace (`copilot plugin marketplace add` / `gh skill install`).
2. **Run a 2-sprint pilot** with 3–5 volunteer developers:
   - Developers run `tortoise scan` locally and submit abstract Friction Cards via `tortoise friction-card` (or direct Draft PRs for small fixes).
   - A rotating human maintainer runs `tortoise aggregate` once per sprint, synthesizes a consolidated Draft PR (1 Copilot request per target), runs synthetic Promptfoo checks, and requests review from a **second distinct human maintainer**.
3. **Measure pilot outcomes** before wider rollout:
   - Reduction in recurring friction scores per skill/agent
   - Actual Copilot premium request spend (target: 1–3 requests/week solo, 1 request/target/sprint for maintainer aggregation)
   - Zero privacy or security incidents
