# AGENTS.md — Contributor & Coding Agent Directives

> **MANDATORY ANTI-DRIFT RULE**: Every modification to this repository **must** strictly preserve Tortoise's original objective and keep all workflows documented in [README.md](README.md) working end-to-end. Never introduce architectural, scope, or governance drift away from the invariants defined below.

## 1. Core Objective (Do Not Drift)

Tortoise exists to help engineering teams and individual developers **continuously improve shared Markdown skills (`SKILL.md`) and custom agents (`.agent.md`) stored in a central GitHub repository**, using evidence from **past and ongoing local GitHub Copilot CLI sessions**.

Every change must continue to serve this progressive workflow:
1. **Solo Developer First**: Analyze local historical and future Copilot CLI sessions on Windows, WSL, Linux, or macOS to diagnose recurring skill/agent friction and propose high-quality improvements.
2. **Federated Team Scale Next**: Scale across a full team via zero-log **Friction Cards** and maintainer aggregation (`tortoise aggregate`) — **never** by centralizing raw developer transcripts on a server or shared repository.

---

## 2. Non-Negotiable Constraints & Invariants

1. **GitHub Copilot CLI as the Sole LLM Backend**:
   - Never add third-party LLM SDKs, external provider API keys, or hosted telemetry backends.
   - All synthesis (`tortoise analyze`) and local synthetic evaluations (`evals/providers/`) must execute exclusively through the local `copilot` CLI.
2. **Zero MCP Requirement**:
   - Assume Model Context Protocol (MCP) servers are disabled. Everything must work through standard local files, SQLite, `git`, `gh`, and `copilot`.
3. **Credit-Frugal / Zero-Token First**:
   - Session discovery (`scan`), `sessionEnd` hook ingestion (`hook-ingest`), friction scoring, deduplication via `~/.tortoise/state.db` (skipping already-`analyzed` and `quarantined` sessions by default), skeletal extraction, 4-layer privacy sanitization (`bundle`), and deterministic linting (`lint`) must cost **0 LLM tokens**.
   - Spend Copilot requests only on bounded, batched, high-signal bundles.
4. **Balanced, High-Impact Privacy Redaction**:
   - **Mask what matters most**: credentials/secrets (PEM keys, DB/JDBC/HTTP auth URIs, JWTs, cloud/Vault/GitHub tokens, config and JSON secret properties), critical & contextual bilingual (EN/FR) PII (Luhn PANs including 2-series, SIN/NAS, SSN, IBAN, emails, phones, DOB, contextual names/addresses), and internal topology (internal URLs/domains, hostnames, proprietary packages/services, local user home paths).
   - **Quarantine critical real PII/keys fail-closed**, and keep `<untrusted_session_evidence nonce="...">` prompt-injection isolation intact across both fresh scans and `--bundle` re-reads.
   - **Preserve actionable technical signal**: do not strip skeletal error signatures, command shapes, or sanitized target-file context to the point of degrading diagnosis quality. Avoid noisy false-positive rules on ordinary code identifiers.
5. **Mandatory Human Gates & Strict Git Governance**:
   - Every Copilot CLI dispatch must pass the interactive **Pre-Flight Privacy Gate** (`run_preflight_gate`) displaying the exact sanitized payload to be sent (except offline `--dump-prompt` / `--mock-response` modes).
   - Every proposed change must require explicit human confirmation, pass deterministic schema & security linting (including newly created untracked files and supporting files), and open exclusively as a **Draft Pull Request** (`gh pr create --draft`) requiring distinct human review (`CODEOWNERS`).
   - **Strictly forbidden**: automated PR approval, automated PR merge (`--auto`), silent file mutation without confirmation, touching paths outside governed skill/agent/plugin/eval directories, or `git push --force`.
6. **Stack-Agnostic, Zero-Dependency Core & Neutral Content**:
   - Keep `dependencies = []` in `pyproject.toml` (Python 3.10+ stdlib-only core, with optional extras for `PyYAML`, `Presidio`, `GLiNER`, `spaCy`).
   - Keep the `general` profile stack-agnostic (framework-specific rules belong in optional extension profiles such as `jvm-spring`, `node-typescript`, `python`, `dotnet`, or custom YAML).
   - Keep all repository code, configs, examples, and documentation **strictly neutral** — never reference any specific employer, internal corporate environment, or personal user profile.

---

## 3. Protected `README.md` End-to-End Workflow Contract

Any change to CLI flags, data models, bundle headers, path resolution, or `state.db` schema must preserve compatibility with every step documented in [README.md](README.md):

- **Readiness & Self-Test**: `tortoise doctor` and `tortoise audit-privacy`
- **Historical Triage (0 tokens)**: `tortoise scan --since 30d` (across single or dual Windows + WSL `--copilot-home` paths and optional `--profile` extensions)
- **Sanitized Bundling (0 tokens)**: `tortoise bundle --since 30d --min-score 2.0 --out-dir .tortoise/bundles`
- **Controlled Synthesis (1 request/target)**:
  - Direct or from saved bundle (`tortoise analyze --bundle ...` or `--target ...`)
  - With external checkout target file (`--target-file ../central-skills-repo/skills/<name>/SKILL.md`), producing clean repository-relative unified diffs
  - Offline inspection (`--dump-prompt`, `--mock-response`)
- **Synthetic Evaluation & Draft PR Governance**:
  - Local Promptfoo before/after comparison (`evals/promptfooconfig.yaml`, `evals/scripts/compare-eval.py`)
  - `tortoise propose --proposal ... --repo-dir ../central-skills-repo [--eval-report ...]` applying cleanly, linting all modified and newly created files, rolling back cleanly on error, and opening a Draft PR
- **Ongoing Capture (0 tokens)**: `tortoise install-hooks` and `tortoise hook-ingest`
- **Federated Team Workflow**: `tortoise friction-card` -> `tortoise aggregate` -> `tortoise analyze --bundle` -> `tortoise propose`
- **Distribution Compatibility**: Valid `agentskills.io` `SKILL.md`, Copilot `.agent.md`, `gh skill install`, and Agent Plugins 1.0 marketplace layout (`tortoise lint skills .github/agents plugins --strict-warnings`)

If a legitimate enhancement adds a new option or subcommand, update [README.md](README.md) and corresponding tests in the same commit without breaking existing documented commands.

---

## 4. Pre-Commit Verification Checklist

Before committing or pushing any change, run all of the following locally and ensure zero failures:

```bash
# 1. Full Python unit & integration test suite (stdlib-only compatible)
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py" -v

# 2. Built-in synthetic red-team privacy self-test
PYTHONPATH=src python -m tortoise audit-privacy

# 3. Deterministic schema & security linter on all bundled skills, agents, and plugins
PYTHONPATH=src python -m tortoise lint skills .github/agents plugins --strict-warnings

# 4. Node.js Promptfoo Copilot CLI provider tests
node --test tests/test_promptfoo_provider.mjs
```
