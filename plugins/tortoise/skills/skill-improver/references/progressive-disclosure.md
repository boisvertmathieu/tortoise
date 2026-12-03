# Progressive Disclosure Guidelines (`agentskills.io`)

Context compaction spikes (`session.compaction_start`) are a primary signal that a skill or custom agent injects too many tokens upfront.

## Target Budget
- **YAML Frontmatter (`name` + `description`)**: Loaded for every session in the index. Keep `description` concise (~30–60 words) so it costs minimal baseline context.
- **Core `SKILL.md` Body**: Target **80–250 lines** (hard warning threshold: 500 lines). Include only the decision tree, mandatory guardrails, and step-by-step execution protocol.
- **`references/` Directory**: Offload detailed checklists, error catalogs, framework idioms, schema specifications, and verbose examples into focused Markdown files under `references/` linked cleanly from `SKILL.md`.
- **`scripts/` Directory**: Offload repetitive deterministic validation or formatting logic into small local scripts instead of repeating long prose rules.

## Refactoring Pattern When Compactions Recur
1. Measure which sections of `SKILL.md` are only needed in specific edge cases.
2. Move those sections to `references/<topic>.md`.
3. Replace them in `SKILL.md` with a 1-line conditional pointer: *"When encountering X, consult `references/<topic>.md`."*
4. Keep mandatory safety/governance invariants inline in `SKILL.md` so they are never missed.
