"""Cross-platform GitHub Copilot CLI `sessionEnd` hook installer and 0-token ingest handler.

IMPORTANT: `handle_session_end_hook` NEVER calls Copilot or any external network service.
It scores the finished session locally in <200ms and updates `~/.tortoise/state.db`.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from tortoise.config import (
    discover_copilot_homes,
    get_state_db_path,
    load_profile,
)
from tortoise.ingest import find_session_by_id, load_session_data
from tortoise.scoring import resolve_primary_target, score_session
from tortoise.state import StateStore


def handle_session_end_hook(
    raw_stdin: str,
    copilot_homes: list[Path] | None = None,
    profile_names: list[str] | None = None,
    state_db_path: Path | None = None,
) -> dict[str, Any]:
    """Process a Copilot CLI `sessionEnd` JSON payload from stdin using 0 LLM tokens."""
    payload: dict[str, Any] = {}
    if raw_stdin.strip():
        try:
            loaded = json.loads(raw_stdin)
            if isinstance(loaded, dict):
                payload = loaded
        except json.JSONDecodeError:
            payload = {}

    session_id = str(payload.get("sessionId") or payload.get("session_id") or "").strip()
    cwd = str(payload.get("cwd") or "").strip()
    reason = str(payload.get("reason") or "complete").strip()

    homes = copilot_homes if copilot_homes is not None else discover_copilot_homes()
    meta = find_session_by_id(session_id, homes, cwd_hint=cwd)
    if meta is None:
        return {"indexed": False, "reason": "no_matching_session_found", "hook_reason": reason}

    profile = load_profile(profile_names)
    session_data = load_session_data(meta)
    score = score_session(session_data, profile)
    target_type, target_name = resolve_primary_target(score)

    store = StateStore(state_db_path or get_state_db_path())
    store.upsert_session(meta, score, target_type, target_name)

    return {
        "indexed": True,
        "session_id": meta.session_id,
        "friction_score": score.total_score,
        "priority": score.priority,
        "target_type": target_type,
        "target_name": target_name,
        "signal_count": len(score.signals),
        "hook_reason": reason,
    }


def install_copilot_hooks(
    target_dir: Path | None = None,
    profiles: list[str] | None = None,
    python_executable: str | None = None,
) -> dict[str, str]:
    """Install `~/.copilot/hooks/skill-retro.json` with Bash and PowerShell 0-token handlers."""
    hooks_dir = target_dir or (Path.home() / ".copilot" / "hooks")
    scripts_dir = hooks_dir / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    py_exec = python_executable or sys.executable
    profile_args = ""
    if profiles:
        profile_args = " " + " ".join(f"--profile {p}" for p in profiles)

    sh_path = scripts_dir / "tortoise-session-end.sh"
    ps1_path = scripts_dir / "tortoise-session-end.ps1"
    json_path = hooks_dir / "skill-retro.json"

    sh_content = f"""#!/usr/bin/env bash
# Tortoise 0-token Copilot CLI sessionEnd hook (never invokes any LLM)
set -euo pipefail
payload="$(cat || true)"
if command -v tortoise >/dev/null 2>&1; then
  printf '%s' "$payload" | tortoise hook-ingest{profile_args} --quiet || true
elif command -v python3 >/dev/null 2>&1; then
  printf '%s' "$payload" | python3 -m tortoise hook-ingest{profile_args} --quiet || true
fi
exit 0
"""

    ps1_content = f"""# Tortoise 0-token Copilot CLI sessionEnd hook (never invokes any LLM)
$ErrorActionPreference = "SilentlyContinue"
$payload = [Console]::In.ReadToEnd()
$tortoiseCmd = Get-Command tortoise -ErrorAction SilentlyContinue
if ($tortoiseCmd) {{
    $payload | & $tortoiseCmd.Source hook-ingest{profile_args} --quiet | Out-Null
}} else {{
    $pyExec = "{py_exec}"
    if (Test-Path $pyExec) {{
        $payload | & $pyExec -m tortoise hook-ingest{profile_args} --quiet | Out-Null
    }}
}}
exit 0
"""

    sh_path.write_text(sh_content, encoding="utf-8", newline="\n")
    ps1_path.write_text(ps1_content, encoding="utf-8", newline="\n")
    try:
        sh_path.chmod(sh_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass

    hook_manifest = {
        "version": 1,
        "hooks": {
            "sessionEnd": [
                {
                    "type": "command",
                    "bash": sh_path.as_posix(),
                    "powershell": str(ps1_path),
                    "timeoutSec": 15,
                }
            ]
        },
    }
    json_path.write_text(json.dumps(hook_manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "manifest": str(json_path),
        "bash_script": str(sh_path),
        "powershell_script": str(ps1_path),
    }
