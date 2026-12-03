# Evaluation Rubric for Skill & Agent Improvements

Use this rubric before proposing any edit to a `SKILL.md` or `.agent.md` file.

## 1. Trigger Precision (`description`)
- Does `description` state **both** what the skill/agent does AND **when** to invoke it?
- Are trigger keywords concrete enough to avoid firing on unrelated tasks?
- Is `description` concise (ideally 1–3 sentences, strictly <= 1024 characters)?

## 2. Structural Clarity & Determinism
- Are workflow steps ordered logically (inspect -> plan -> execute -> verify)?
- Are hard constraints stated affirmatively and unambiguously (e.g., "Always run X before Y", "Never do Z")?
- Does the skill specify how to verify completion or recover from common tool errors?

## 3. Generalizability (Anti-Overfitting)
- Would the new rule help across multiple repositories/tasks in this category?
- Avoid hardcoding single repository paths, internal hostnames, ticket numbers, or project-specific business nouns.

## 4. Security & Least Privilege
- No dangerous shell constructs (`curl | sh`, `iex`, `rm -rf`, `git push --force`, `--no-verify`).
- No governance bypasses (no auto-approve, no auto-merge, no skipping human review).
- For `.agent.md` review/analysis personas, restrict `tools` to read-only capabilities (`read`, `search`).

## 5. Synthetic Testability
- Every proposed rule must map to at least one deterministic assertion (`icontains`, `not-icontains`, `regex`, or `javascript`) in a synthetic Promptfoo test case.
