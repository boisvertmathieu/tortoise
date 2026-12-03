# Writing Custom Friction Profiles & Synthetic Evaluations

Tortoise is stack-agnostic by default. Its `general` profile detects universal coding-agent friction (skill failures, user steering corrections in EN/FR, repeated tool/build/test loops, context compaction spikes, permission denials, and missing-skill opportunities).

You can layer one or more stack-specific profiles on top of `general` without modifying Tortoise's source code.

## 1. Using Built-In Profiles

List available built-in profiles:

```bash
tortoise profiles
```

Built-in profiles:
- `general` (always loaded as base)
- `jvm-spring` (Maven/Gradle, Spring context, JPA/Flyway/Liquibase, Testcontainers)
- `node-typescript` (TypeScript compiler errors, ESM/CJS mismatches, Vite/Vitest/Jest)
- `python` (mypy/Pydantic/pytest/packaging errors)
- `dotnet` (C# compiler/DI/EF Core errors)

Combine multiple profiles in one scan:

```bash
tortoise scan --since 30d --profile python --profile node-typescript
```

## 2. Authoring a Custom YAML Profile

Create a YAML file (see `config/profiles/custom-profile.example.yaml`) extending `general`:

```yaml
name: my-stack
description: Custom friction rules for our internal platform tooling.
extends: general

# Optional weight overrides
weights:
  build_test_retry_loop: 3.5

# Optional extra build/test command signatures
build_test_command_patterns:
  - "\\b(?:bazel|buck2|make)\\s+(?:test|build)\\b"

# Domain-specific recurring error signatures
error_patterns:
  - name: schema_validation_failure
    pattern: "(?:SchemaValidationError|InvalidOpenApiSpec|ContractMismatch)"
    weight: 2.5

# Recurring task classifiers for missing-skill detection
task_classifiers:
  - tag: contract-testing
    pattern: "\\b(?:pact|openapi|json-schema|contract test|wiremock)\\b"
```

Pass the file path directly to any Tortoise scan/bundle/analyze command:

```bash
tortoise scan --profile ./my-stack.yaml
tortoise bundle --profile ./my-stack.yaml --since 14d
```

## 3. Writing Synthetic Promptfoo Evaluations

Promptfoo runs locally using Tortoise's custom Copilot CLI provider (`evals/providers/copilot-cli-provider.mjs` or `evals/providers/copilot_cli_provider.py`), requiring **no third-party API keys**.

### Rules for Good Synthetic Test Cases
1. **100% Synthetic Inputs**: Use fictional entities (`WidgetService`, `OrderItem`, `example.com`), never real customer or proprietary system identifiers.
2. **Deterministic Assertions First**: Prefer `icontains`, `not-icontains`, `regex`, and `javascript` assertions over LLM-as-a-judge assertions so evaluations cost zero extra Copilot requests.
3. **One Regression Case per Friction Fix**: Whenever `tortoise analyze` proposes a patch, copy its `## Synthetic Evaluation Case` YAML block into your skill's Promptfoo suite.

### Measuring Before vs. After for a Draft PR

```bash
# 1. Run baseline on main branch
npx promptfoo eval -c evals/promptfooconfig.yaml -o evals/results/baseline.json

# 2. Apply candidate diff to your skill/agent on a feature branch
# 3. Run candidate evaluation
npx promptfoo eval -c evals/promptfooconfig.yaml -o evals/results/candidate.json

# 4. Generate Markdown PR comparison table
python evals/scripts/compare-eval.py \
  evals/results/baseline.json \
  evals/results/candidate.json \
  --out .tortoise/eval-diff.md
```

Attach `.tortoise/eval-diff.md` directly to your Draft PR:

```bash
tortoise propose \
  --proposal .tortoise/proposals/<file>.proposal.json \
  --repo-dir ../central-skills-repo \
  --eval-report .tortoise/eval-diff.md
```
