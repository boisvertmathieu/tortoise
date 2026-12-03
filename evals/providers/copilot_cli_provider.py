"""Custom Python Promptfoo provider backed exclusively by local GitHub Copilot CLI."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def call_api(prompt: str, options: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """Promptfoo Python provider entrypoint invoking `copilot -p ... -s` locally."""
    cfg = options.get("config", {}) if isinstance(options, dict) else {}

    if isinstance(cfg.get("mock_response"), str):
        return {
            "output": cfg["mock_response"],
            "metadata": {"mode": "mock"},
        }

    copilot_bin = shutil.which(str(cfg.get("copilot_bin") or "copilot"))
    if not copilot_bin:
        return {"error": "GitHub Copilot CLI (`copilot`) not found on PATH."}

    model = str(cfg.get("model") or os.environ.get("COPILOT_MODEL") or "").strip()
    timeout_sec = int(cfg.get("timeout_sec") or 120)
    skill_file = str(cfg.get("skill_file") or context.get("vars", {}).get("skillFile") or "").strip()

    if skill_file:
        full_prompt = (
            f"Follow the instructions defined in @{skill_file} strictly. "
            "Do not execute shell commands or modify files. Answer the task below directly:\n\n"
            f"{prompt}"
        )
    else:
        full_prompt = (
            "Do not execute shell commands or modify files. Answer the prompt below directly:\n\n"
            f"{prompt}"
        )

    env = os.environ.copy()
    if model:
        env["COPILOT_MODEL"] = model

    try:
        if len(full_prompt) > 6000:
            with tempfile.TemporaryDirectory(prefix="tortoise_pf_") as tmpdir:
                pfile = Path(tmpdir) / "eval-prompt.md"
                pfile.write_text(full_prompt, encoding="utf-8")
                wrapper = (
                    f"Read and answer @{pfile.as_posix()}. "
                    "Do not execute shell commands or modify files."
                )
                proc = subprocess.run(
                    [copilot_bin, "-p", wrapper, "-s"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    check=False,
                )
        else:
            proc = subprocess.run(
                [copilot_bin, "-p", full_prompt, "-s"],
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )

        if proc.returncode != 0:
            return {
                "error": f"Copilot CLI exited with code {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:400]}"
            }
        output = (proc.stdout or "").strip()
        if not output:
            return {"error": "Copilot CLI returned an empty response."}
        return {"output": output, "metadata": {"model": model or "copilot-default"}}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Copilot CLI invocation failed: {exc}"}
