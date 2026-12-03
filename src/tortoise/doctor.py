"""Environment readiness diagnostics (`tortoise doctor`)."""

from __future__ import annotations

import platform
import shutil
import sys
from pathlib import Path
from typing import Any

from tortoise.analyzer import find_copilot_binary
from tortoise.compat_yaml import has_pyyaml
from tortoise.config import (
    discover_copilot_homes,
    get_state_db_path,
    list_builtin_profiles,
    load_policy,
)
from tortoise.privacy.layer1_secrets import find_gitleaks_binary
from tortoise.privacy.layer2_pii import has_gliner, has_presidio, has_spacy


def run_doctor(
    policy_path: str | None = None,
    copilot_homes: list[str] | None = None,
    state_db: str | None = None,
) -> dict[str, Any]:
    """Collect local toolchain, privacy engine, and Copilot CLI session path status."""
    policy = load_policy(policy_path)
    homes = discover_copilot_homes(copilot_homes)
    db_path = get_state_db_path(state_db)

    home_reports: list[dict[str, Any]] = []
    for home in homes:
        exists = False
        has_db = False
        events_count = 0
        access_error = ""
        try:
            exists = home.exists()
            if exists:
                store_db = home / "session-store.db"
                has_db = store_db.is_file()
                state_dir = home / "session-state"
                if state_dir.is_dir():
                    events_count = sum(1 for p in state_dir.glob("*/events.jsonl") if p.is_file())
        except OSError as exc:
            access_error = str(exc)
        entry: dict[str, Any] = {
            "path": str(home),
            "exists": exists,
            "has_session_store_db": has_db,
            "events_jsonl_count": events_count,
        }
        if access_error:
            entry["access_error"] = access_error
        home_reports.append(entry)

    gitleaks_bin = find_gitleaks_binary(policy)
    copilot_bin = find_copilot_binary()
    gh_bin = shutil.which("gh")
    node_bin = shutil.which("node")
    npx_bin = shutil.which("npx")

    privacy_profile = str(policy.get("privacy_profile", "standard"))
    require_gitleaks = bool(policy.get("engines", {}).get("require_gitleaks", False))
    require_presidio = bool(policy.get("engines", {}).get("require_presidio", False))

    strict_blockers: list[str] = []
    if require_gitleaks and not gitleaks_bin:
        strict_blockers.append("gitleaks binary is required by active policy but not found on PATH")
    if require_presidio and not has_presidio():
        strict_blockers.append("presidio-analyzer is required by active policy but not installed")

    state_counts: dict[str, int] = {}
    try:
        state_db_exists = Path(db_path).is_file()
        if state_db_exists:
            from tortoise.state import StateStore

            state_counts = StateStore(Path(db_path)).summary_counts()
    except OSError:
        state_db_exists = False

    return {
        "os": f"{platform.system()} {platform.release()}",
        "python": sys.version.split()[0],
        "privacy_profile": privacy_profile,
        "strict_blockers": strict_blockers,
        "engines": {
            "pyyaml": has_pyyaml(),
            "gitleaks": gitleaks_bin or False,
            "presidio": has_presidio(),
            "gliner": has_gliner(),
            "spacy": has_spacy(),
            "builtin_secrets_and_pii": True,
        },
        "cli_tools": {
            "copilot": copilot_bin or False,
            "gh": gh_bin or False,
            "node": node_bin or False,
            "npx": npx_bin or False,
        },
        "copilot_homes": home_reports,
        "state_db": str(db_path),
        "state_db_exists": state_db_exists,
        "state_counts": state_counts,
        "builtin_profiles": list_builtin_profiles(),
    }
