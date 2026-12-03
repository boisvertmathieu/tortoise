# Architecture Guide

Tortoise follows a **Local-First & Federated** architecture built around two strict invariants:

1. **Raw session data never leaves the developer workstation.**
2. **External LLM calls happen only on bounded, 4-layer anonymized, human-approved bundles.**

## Local Retrospective Pipeline

```mermaid
flowchart TD
    subgraph Sources["1. Local Sources — Windows / WSL / POSIX (0 tokens)"]
        DB["session-store.db (SQLite, read-only)"]
        EV["session-state/*/events.jsonl"]
        HK["sessionEnd Hook (~/.copilot/hooks/)"]
    end

    subgraph Triage["2. Zero-Token Triage & Skeletal Extraction"]
        SC["Heuristic Friction Scorer (pluggable YAML profiles)"]
        ST["Local Registry (~/.tortoise/state.db)"]
        EX["Bounded Structural Extractor (no raw blobs)"]
    end

    subgraph Privacy["3. 4-Layer Local Privacy Pipeline"]
        L1["Layer 1: Gitleaks + Built-in Secret Scanner"]
        L2["Layer 2: Presidio + GLiNER/spaCy + Algorithmic FR/EN PII"]
        L3["Layer 3: Sessionless Policy Redactor (topology, paths, stacktrace allow-list)"]
        L4["Layer 4: Fail-Closed Verifier, Entropy Guard & Prompt-Injection Defang"]
    end

    subgraph Gate["4. Mandatory Human Pre-Flight Gate"]
        REV["Interactive Redaction Report + Exact Payload Review (y/N)"]
    end

    subgraph Analysis["5. Credit-Frugal Synthesis (1-3 Copilot reqs/batch)"]
        CP["copilot -p ... -s (read-only, nonce-delimited)"]
        PROP["Structured Proposal: Diagnosis + Unified Diff + Synthetic Eval"]
    end

    subgraph Governance["6. Central Repository Governance"]
        PF["Local Promptfoo Synthetic Eval (before/after)"]
        LT["Deterministic Linter (tortoise lint + Gitleaks CI)"]
        PR["gh pr create --draft"]
        HUM["Mandatory Distinct Human Approval (CODEOWNERS)"]
    end

    DB --> SC
    EV --> SC
    HK -. "Marks session locally (<200ms)" .-> SC
    SC --> ST
    SC --> EX
    EX --> L1 --> L2 --> L3 --> L4
    L4 -- "Critical PII / Residual Secret / Missing Strict Engine" --> Q["Local Quarantine (zero dispatch)"]
    L4 -- "PASS" --> REV
    REV -- "Explicit approval" --> CP
    CP --> PROP --> PF --> LT --> PR --> HUM
```

## Federated Team Scale Architecture

When scaling from a single developer to an engineering organization, Tortoise intentionally avoids creating a centralized session database. Each developer keeps telemetry strictly local and contributes only abstract, privacy-verified artifacts:

```mermaid
flowchart LR
    subgraph DevA["Workstation A (Local)"]
        SA["Local Sessions A"] --> PA["Tortoise CLI + Privacy Gate A"]
        PA --> CA["Copilot CLI (Developer A credits)"]
    end

    subgraph DevB["Workstation B (Local)"]
        SB["Local Sessions B"] --> PB["Tortoise CLI + Privacy Gate B"]
        PB --> CB["Copilot CLI (Developer B credits)"]
    end

    subgraph Central["Central Skills & Agents Git Repository"]
        FC["GitHub Issues: Federated Friction Cards (zero logs)"]
        MAINT["Rotating Human Maintainer (tortoise aggregate)"]
        PR["Draft PRs + Synthetic Promptfoo Evals"]
        CI["Zero-LLM CI Lint (tortoise lint + Gitleaks)"]
        REV["Mandatory Distinct Human Review (CODEOWNERS)"]
    end

    CA -- "Abstract Friction Card" --> FC
    CB -- "Abstract Friction Card" --> FC
    CA -- "Direct targeted Draft PR" --> PR
    FC --> MAINT --> PR --> CI --> REV
    REV -- "gh skill install / copilot plugin update" --> DevA
    REV -- "gh skill install / copilot plugin update" --> DevB
```

## Copilot CLI Storage & Hook Integration

### Read-Only Session Ingestion
- **`session-store.db`**: Opened read-only (`?mode=ro`) with dynamic `PRAGMA table_info` schema inspection so minor CLI version upgrades do not break ingestion. Reads `sessions`, `turns`, `checkpoints`, and `session_files`.
- **`session-state/<uuid>/events.jsonl`**: Parsed line-by-line for granular signals:
  - `skill.invoked` / `subagent.started` / `agent.*`
  - `tool.execution_start` / `tool.execution_complete` (`success`, `exitCode`, `result`)
  - `user.message` / `assistant.message`
  - `session.compaction_start` (context bloat / progressive disclosure indicator)
  - `permission.completed` (tool permission misalignment)
- **Dual Windows + WSL Support**: Multiple Copilot homes can be scanned in one invocation via repeated `--copilot-home` flags or `TORTOISE_COPILOT_HOMES`.

### Zero-Token `sessionEnd` Hook
Copilot CLI pipes `{ "sessionId", "timestamp", "cwd", "reason" }` via `stdin` to the `sessionEnd` hook. Tortoise's hook (`tortoise hook-ingest`) completes in under 200ms, stores only metadata and numeric friction scores in `~/.tortoise/state.db`, and never calls any LLM or network endpoint.

## Token-Budget Economics

- **90–95% of sessions are eliminated at 0 tokens** by the heuristic friction scorer.
- Remaining sessions are reduced to **skeletal condensates** (failed commands, deduplicated error signatures, bounded correction snippets) — never raw transcripts or full file contents.
- Up to 15 condensates targeting the same skill or agent are packed into **one Markdown bundle capped at 6,000 tokens** (configurable via `bundling.max_tokens`), requiring **1 Copilot CLI call per target** during a weekly or sprint review.
