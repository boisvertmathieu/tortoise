# Tortoise

**Local-first, privacy-hardened continuous improvement toolkit for GitHub Copilot CLI skills (`SKILL.md`) and custom agents (`.agent.md`).**

Tortoise helps solo developers and engineering teams systematically improve shared Markdown skills and agents using historical and ongoing local GitHub Copilot CLI sessions — **without** centralizing session logs, **without** MCP servers, **without** third-party LLM API keys, and **without** automated PR approvals.

## Core Design Principles

1. **Local-First & Federated (Zero Centralized Transcripts)**: Raw Copilot CLI histories (`session-store.db`, `events.jsonl`) never leave the developer's workstation. Teams collaborate via abstract, zero-log **Friction Cards** and human-reviewed **Draft Pull Requests**.
2. **Zero-Token First**: Session ingestion, friction scoring, deduplication, skeletal extraction, 4-layer privacy redaction, and Markdown linting run 100% locally with **zero LLM tokens**. Only high-signal, batched bundles consume Copilot requests (typically 1–3 requests per weekly review).
3. **4-Layer Privacy Pipeline & Fail-Closed Quarantine**:
   - **Layer 1 (Secrets)**: Gitleaks CLI + built-in secret scanner (PEM keys, JDBC/DB URIs, config passwords, JWTs, cloud/Vault/GitHub tokens).
   - **Layer 2 (Bilingual FR/EN PII)**: Microsoft Presidio + optional local GLiNER / spaCy NER + built-in algorithmic validators (Luhn PAN, Luhn Canadian SIN, US SSN, MOD-97 IBAN, emails, phones, IPs, postal codes, bilingual contextual names/DOB/addresses).
   - **Layer 3 (Organization Topology)**: Configurable `redaction-policy.yaml` with sessionless consistent pseudonymization (internal URLs/hostnames, package prefixes, employee/ticket IDs, user home paths, stacktrace allow-list).
   - **Layer 4 (Fail-Closed Verifier & Quarantine)**: Independent post-redaction audit (critical PII quarantine, Shannon entropy check, strict required-engine enforcement, indirect prompt-injection defanging and cryptographic nonce isolation).
4. **Mandatory Human Gate & Git Governance**: Every LLM dispatch passes an interactive **Pre-Flight Privacy Review**. Every improvement lands as a **Draft PR** (`gh pr create --draft`) requiring human `CODEOWNERS` approval — never auto-approved, never auto-merged, never force-pushed.
5. **Stack-Agnostic & Open Standards**: Ships with a language-agnostic `general` friction profile plus optional stack extensions (`jvm-spring`, `node-typescript`, `python`, `dotnet`, or custom YAML). Conforms to **Agent Skills (`agentskills.io`)**, **Agent Plugins 1.0**, GitHub Copilot `.agent.md`, and **Promptfoo**.

---

## Quickstart

### 1. Install Locally (Windows, WSL, Linux, macOS)

Tortoise's core CLI runs with **Python 3.10+ stdlib only** (ideal for air-gapped or restricted workstations) and automatically activates optional privacy engines when installed.

```bash
# Core install (zero mandatory external dependencies)
pip install -e .

# Optional: add PyYAML + Microsoft Presidio
pip install -e ".[pii]"

# Optional: add local multilingual GLiNER NER (or use `.[spacy]`)
pip install -e ".[full]"
```

Verify your environment and run the built-in synthetic privacy self-test:

```bash
tortoise doctor
tortoise audit-privacy
```

### 2. Scan Past Copilot CLI Sessions (0 Tokens)

Tortoise discovers `~/.copilot` (`%USERPROFILE%\.copilot` on Windows, `~/.copilot` on WSL/Linux/macOS) or multiple homes simultaneously:

```bash
# Scan sessions from the last 30 days using the general stack-agnostic profile
tortoise scan --since 30d

# Combine Windows + WSL Copilot directories and add optional stack profiles
tortoise scan --since 30d \
  --copilot-home "C:\Users\<you>\.copilot" \
  --copilot-home "/mnt/c/Users/<you>/.copilot" \
  --profile python --profile node-typescript
```

### 3. Extract & Sanitize Friction Bundles (0 Tokens)

```bash
# Build 4-layer anonymized, token-budgeted Markdown bundles locally
tortoise bundle --since 30d --min-score 2.0 --out-dir .tortoise/bundles
```

Inspect the generated `*.bundle.md` and `*.redaction-report.json` files locally. Any session containing critical real financial/identity PII or private keys is automatically **quarantined** and excluded.

### 4. Analyze via Copilot CLI with Mandatory Pre-Flight Gate (1 Request per Target)

```bash
# Displays full redaction report + exact payload and requires interactive [y/N] approval
tortoise analyze \
  --target my-skill \
  --target-file ../central-skills-repo/skills/my-skill/SKILL.md \
  --model gpt-4.1

# Offline / 0-credit inspection mode:
tortoise analyze --target my-skill --dump-prompt .tortoise/prompt-preview.md
```

### 5. Evaluate Locally with Promptfoo & Open a Draft PR

```bash
# Optional: run synthetic Promptfoo before/after evaluation via local Copilot CLI
npx promptfoo eval -c evals/promptfooconfig.yaml -o evals/results/baseline.json
# (apply candidate edit or inspect proposal)
npx promptfoo eval -c evals/promptfooconfig.yaml -o evals/results/candidate.json
python evals/scripts/compare-eval.py evals/results/baseline.json evals/results/candidate.json --out .tortoise/eval-diff.md

# Review diff, run deterministic security lint, and create Draft PR (never auto-merged)
tortoise propose \
  --proposal .tortoise/proposals/<proposal>.proposal.json \
  --repo-dir ../central-skills-repo \
  --eval-report .tortoise/eval-diff.md
```

### 6. Capture Future Sessions Automatically (0-Token `sessionEnd` Hook)

```bash
# Installs ~/.copilot/hooks/skill-retro.json with cross-platform Bash + PowerShell scripts
tortoise install-hooks
```

The hook executes in <200ms at session end, scores friction locally in `~/.tortoise/state.db`, and **never** calls Copilot or any external network service.

---

## Federated Team Workflow (Scaling Without Sharing Transcripts)

1. **Individual Contributors** run `tortoise scan` / `tortoise bundle` locally and submit abstract, zero-log **Friction Cards**:
   ```bash
   tortoise friction-card \
     --target-type skill \
     --target-name api-review \
     --area api-design \
     --friction-type missing_guardrail \
     --symptom "Repeated retries because pagination edge cases are not specified." \
     --suggestion "Add explicit pagination & idempotency checklist item." \
     --repo org/central-skills-repo
   ```
2. **Rotating Human Maintainer** aggregates open Friction Cards once per sprint into one sanitized bundle (1 Copilot request per target):
   ```bash
   tortoise aggregate --repo org/central-skills-repo --out-dir .tortoise/aggregated
   tortoise analyze --bundle .tortoise/aggregated/<bundle>.bundle.md --target-file ../central-skills-repo/skills/api-review/SKILL.md
   tortoise propose --proposal .tortoise/proposals/<proposal>.proposal.json --repo-dir ../central-skills-repo
   ```
3. **Second Human Reviewer (`CODEOWNERS`)** reviews the Draft PR, deterministic CI lint results (`skills-security-lint.yml`), and synthetic Promptfoo comparison table before approving.

---

## Distributing the Meta-Skill & Plugin

Tortoise ships both as a standalone `agentskills.io` skill and as an Agent Plugins 1.0 Copilot CLI marketplace catalog:

- **Install meta-skill directly**:
  ```bash
  gh skill install boisvertmathieu/tortoise skill-improver
  ```
- **Install via Copilot CLI Plugin Marketplace** (includes `skill-improver`, read-only `skill-maintainer` agent, and 0-token hook manifest):
  ```bash
  copilot plugin marketplace add boisvertmathieu/tortoise
  copilot plugin install tortoise@tortoise-marketplace
  ```

---

## CLI Command Reference

| Command | Tokens | Purpose |
| :--- | :---: | :--- |
| `tortoise doctor` | 0 | Check Python, Gitleaks, Presidio, GLiNER/spaCy, Copilot CLI, `gh`, Node, and Copilot paths |
| `tortoise audit-privacy` | 0 | Run built-in 11-case synthetic red-team privacy self-test |
| `tortoise profiles` | 0 | List available friction scoring profiles |
| `tortoise scan` | 0 | Scan local `session-store.db` + `events.jsonl` and score friction into `~/.tortoise/state.db` |
| `tortoise bundle` | 0 | Extract skeletal friction condensates, apply 4-layer privacy pipeline, save local bundles |
| `tortoise analyze` | 1/bundle | Run mandatory Pre-Flight Gate and synthesize diff + synthetic Promptfoo test via Copilot CLI |
| `tortoise propose` | 0 | Review diff, lint modified Markdown files, and open a Draft PR (`gh pr create --draft`) |
| `tortoise friction-card` | 0 | Privacy-check and submit an abstract federated Friction Card GitHub Issue |
| `tortoise aggregate` | 0 | Maintainer workflow: fetch open Friction Cards and pack into consolidated sanitized bundles |
| `tortoise lint <paths>` | 0 | Deterministic schema (`agentskills.io` / `.agent.md`), security, prompt-injection & secret linter |
| `tortoise install-hooks` | 0 | Install cross-platform Bash & PowerShell 0-token `sessionEnd` hook into `~/.copilot/hooks/` |
| `tortoise hook-ingest` | 0 | Internal stdin handler invoked by Copilot CLI `sessionEnd` hook |

---

## Repository Structure

```text
tortoise/
├── src/tortoise/                 # Python CLI, ingestion, scoring, 4-layer privacy, governance, linter
├── config/                       # Organization redaction-policy template, gitleaks.toml, custom profile example
├── skills/skill-improver/        # Open-standard Agent Skill (agentskills.io) + references/
├── .github/agents/               # Read-only skill-maintainer.agent.md custom Copilot agent
├── .github/plugin/               # Copilot CLI plugin marketplace catalog (marketplace.json)
├── plugins/tortoise/             # Agent Plugins 1.0 distributable bundle
├── hooks/                        # Standalone cross-platform sessionEnd hook scripts (Bash & PowerShell)
├── evals/                        # Local Promptfoo Copilot CLI providers (JS & Python), suite & diff reporter
├── .github/workflows/            # CI suite + reusable zero-LLM skills-security-lint.yml workflow
├── .github/ISSUE_TEMPLATE/       # Federated Friction Card GitHub Issue Form
├── .github/PULL_REQUEST_TEMPLATE.md
├── .github/CODEOWNERS.example
├── docs/                         # Architecture, Privacy & Compliance, Enterprise Rollout, Profiles & Evals
└── tests/                        # Unit, integration, privacy red-team, hook, and Node provider tests
```

## Documentation

- [Architecture Guide](docs/architecture.md)
- [Privacy & Enterprise Compliance](docs/privacy-and-compliance.md)
- [Enterprise Rollout Playbook (Phase 0 to Phase 3)](docs/enterprise-rollout.md)
- [Writing Custom Friction Profiles & Synthetic Evaluations](docs/writing-profiles-and-evals.md)
