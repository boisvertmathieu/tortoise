## Summary

- **Target Type & Name**: _(e.g., `skill / api-review` or `agent / code-auditor`)_
- **Related Friction Cards / Issues**: _(e.g., Fixes #12, #15 — or N/A for solo retrospective)_

## Root Cause Diagnosis

- _Summarize the recurring instruction gap, trigger mismatch, or context bloat addressed by this change._

## Proposed Changes

- _List the minimal edits made to `SKILL.md` / `.agent.md` / `references/`._

## Synthetic Evaluation Results (Before / After)

_Paste output from `python evals/scripts/compare-eval.py baseline.json candidate.json` here:_

| Synthetic Scenario | Baseline | Candidate | Delta |
| :--- | :---: | :---: | :---: |
| _Example synthetic case_ | FAIL | PASS | **IMPROVED** |

## Mandatory Governance & Privacy Checklist

- [ ] No raw Copilot CLI session logs, transcripts, or screenshots were shared or committed.
- [ ] All friction evidence passed Tortoise's 4-layer local anonymization pipeline and mandatory Pre-Flight human review.
- [ ] Changes contain zero secrets, zero PII, zero proprietary hostnames/URLs, and zero hardcoded user paths.
- [ ] `tortoise lint` passes with zero errors (`agentskills.io` / `.agent.md` schema + security checks).
- [ ] **Human Approval Required**: This PR was created as a Draft and requires review and explicit approval by a distinct human reviewer (`CODEOWNERS`). Automated or AI-driven approval/merge is strictly prohibited.
