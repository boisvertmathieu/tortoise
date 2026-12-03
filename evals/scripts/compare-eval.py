#!/usr/bin/env python3
"""Compare two Promptfoo JSON evaluation outputs (baseline vs candidate) into a PR Markdown table.

Usage:
    python evals/scripts/compare-eval.py baseline.json candidate.json [--out report.md]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _extract_results(data: dict[str, Any]) -> list[dict[str, Any]]:
    # Supports both Promptfoo v0.80+ (`results.results`) and flat (`results`) schemas
    results_block = data.get("results", data)
    if isinstance(results_block, dict) and isinstance(results_block.get("results"), list):
        return results_block["results"]
    if isinstance(results_block, list):
        return results_block
    return []


def _case_key(item: dict[str, Any], index: int) -> str:
    test_case = item.get("testCase") or {}
    desc = test_case.get("description") or item.get("description")
    if isinstance(desc, str) and desc.strip():
        return desc.strip()
    return f"Case #{index + 1}"


def compare_eval_files(baseline_path: Path, candidate_path: Path) -> str:
    base_raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    cand_raw = json.loads(candidate_path.read_text(encoding="utf-8"))

    base_items = _extract_results(base_raw)
    cand_items = _extract_results(cand_raw)

    base_map = {_case_key(it, i): it for i, it in enumerate(base_items)}
    cand_map = {_case_key(it, i): it for i, it in enumerate(cand_items)}

    all_keys = list(dict.fromkeys(list(base_map.keys()) + list(cand_map.keys())))

    base_pass = 0
    cand_pass = 0
    regressions = 0
    improvements = 0

    rows: list[str] = []
    for key in all_keys:
        b = base_map.get(key)
        c = cand_map.get(key)
        b_ok = bool(b.get("success")) if b else None
        c_ok = bool(c.get("success")) if c else None

        if b_ok:
            base_pass += 1
        if c_ok:
            cand_pass += 1

        if b_ok is True and c_ok is False:
            delta = "REGRESSION"
            regressions += 1
        elif b_ok is False and c_ok is True:
            delta = "IMPROVED"
            improvements += 1
        elif b_ok is None and c_ok is True:
            delta = "NEW (PASS)"
            improvements += 1
        elif b_ok is None and c_ok is False:
            delta = "NEW (FAIL)"
            regressions += 1
        else:
            delta = "UNCHANGED"

        b_str = "PASS" if b_ok is True else ("FAIL" if b_ok is False else "N/A")
        c_str = "PASS" if c_ok is True else ("FAIL" if c_ok is False else "N/A")
        safe_key = key.replace("|", "\\|")
        rows.append(f"| {safe_key} | {b_str} | {c_str} | **{delta}** |")

    total = len(all_keys)
    lines = [
        f"**Summary**: Baseline `{base_pass}/{total}` -> Candidate `{cand_pass}/{total}` "
        f"(+{improvements} improved/new pass, {regressions} regression(s))",
        "",
        "| Synthetic Scenario | Baseline | Candidate | Delta |",
        "| :--- | :---: | :---: | :---: |",
        *rows,
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Promptfoo before/after PR comparison table.")
    parser.add_argument("baseline", help="Path to baseline Promptfoo JSON results")
    parser.add_argument("candidate", help="Path to candidate Promptfoo JSON results")
    parser.add_argument("--out", default=None, help="Optional output Markdown file path")
    args = parser.parse_args()

    md = compare_eval_files(Path(args.baseline), Path(args.candidate))
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"Wrote comparison table to {args.out}")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
