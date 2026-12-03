"""Configuration loading, multi-source Copilot CLI home discovery, and defaults."""

from __future__ import annotations

import os
import platform
from importlib import resources
from pathlib import Path
from typing import Any

from tortoise.compat_yaml import safe_load

DEFAULT_STATE_DIR = Path.home() / ".tortoise"
DEFAULT_STATE_DB = DEFAULT_STATE_DIR / "state.db"


def get_defaults_dir() -> Path:
    """Return filesystem path to bundled package defaults."""
    return Path(str(resources.files("tortoise").joinpath("defaults")))


def get_default_gitleaks_config() -> Path:
    """Return path to the bundled extended Gitleaks TOML configuration."""
    return get_defaults_dir() / "gitleaks.toml"


_ADDITIVE_TOPOLOGY_LISTS = {
    "internal_domains",
    "internal_host_keywords",
    "internal_package_prefixes",
    "internal_service_names",
}


def _dedup_strings(items: list[Any]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for item in items:
        key = str(item).lower() if isinstance(item, str) else repr(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _merge_custom_patterns(base_list: list[Any], override_list: list[Any]) -> list[Any]:
    by_name: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    extras: list[Any] = []
    for entry in base_list:
        if isinstance(entry, dict) and entry.get("name"):
            nm = str(entry["name"])
            if nm not in by_name:
                order.append(nm)
            by_name[nm] = dict(entry)
        else:
            extras.append(entry)
    for entry in override_list:
        if isinstance(entry, dict) and entry.get("name"):
            nm = str(entry["name"])
            if nm not in by_name:
                order.append(nm)
            by_name[nm] = dict(entry)
        else:
            extras.append(entry)
    return [by_name[nm] for nm in order] + extras


def _deep_merge(
    base: dict[str, Any], override: dict[str, Any], parent_key: str = ""
) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        existing = merged.get(key)
        if isinstance(val, dict) and isinstance(existing, dict):
            merged[key] = _deep_merge(existing, val, parent_key=key)
        elif (
            isinstance(val, list)
            and isinstance(existing, list)
            and (
                (parent_key == "topology" and key in _ADDITIVE_TOPOLOGY_LISTS)
                or (parent_key == "" and key == "stacktrace_allowlist")
            )
        ):
            merged[key] = _dedup_strings(list(existing) + list(val))
        elif (
            isinstance(val, list)
            and isinstance(existing, list)
            and parent_key == ""
            and key == "custom_patterns"
        ):
            merged[key] = _merge_custom_patterns(existing, val)
        else:
            merged[key] = val
    return merged


def load_policy(policy_path: str | Path | None = None) -> dict[str, Any]:
    """Load the redaction/privacy policy, merging user overrides over bundled defaults."""
    default_file = get_defaults_dir() / "redaction-policy.yaml"
    base_policy: dict[str, Any] = safe_load(default_file.read_text(encoding="utf-8")) or {}

    candidate_paths: list[Path] = []
    if policy_path:
        candidate_paths.append(Path(policy_path).expanduser())
    else:
        env_path = os.environ.get("TORTOISE_POLICY")
        if env_path:
            candidate_paths.append(Path(env_path).expanduser())
        for auto_path in (
            Path.cwd() / "redaction-policy.local.yaml",
            Path.cwd() / "redaction-policy.yaml",
            DEFAULT_STATE_DIR / "redaction-policy.yaml",
        ):
            try:
                if auto_path.is_file():
                    candidate_paths.append(auto_path)
                    break
            except OSError:
                continue

    for path in candidate_paths:
        if not path.is_file():
            raise FileNotFoundError(f"Redaction policy file not found: {path}")
        user_data = safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(user_data, dict):
            raise ValueError(f"Invalid redaction policy YAML in {path}: expected mapping.")
        user_engines = user_data.get("engines")
        if isinstance(user_engines, dict):
            gl_cfg = str(user_engines.get("gitleaks_config") or "").strip()
            if gl_cfg:
                gl_path = Path(gl_cfg).expanduser()
                if not gl_path.is_absolute():
                    rel_to_policy = (path.parent / gl_path).resolve()
                    if rel_to_policy.is_file():
                        user_engines = dict(user_engines)
                        user_engines["gitleaks_config"] = str(rel_to_policy)
                        user_data = dict(user_data)
                        user_data["engines"] = user_engines
        base_policy = _deep_merge(base_policy, user_data)

    # Enforce strict profile defaults when privacy_profile == "strict"
    if str(base_policy.get("privacy_profile", "standard")).lower() == "strict":
        engines = base_policy.setdefault("engines", {})
        engines.setdefault("require_gitleaks", True)
        engines.setdefault("require_presidio", True)
        if engines.get("require_gitleaks") is False:
            engines["require_gitleaks"] = True
        if engines.get("require_presidio") is False:
            engines["require_presidio"] = True
        verification = base_policy.setdefault("verification", {})
        verification["quarantine_on_critical_pii"] = True
        verification["quarantine_on_unredacted_secret"] = True
        verification["quarantine_on_high_entropy_residual"] = True

    return base_policy


def list_builtin_profiles() -> list[str]:
    """Return available built-in friction profile names."""
    profiles_dir = get_defaults_dir() / "profiles"
    if not profiles_dir.is_dir():
        return ["general"]
    return sorted(p.stem for p in profiles_dir.glob("*.yaml"))


def load_profile(profile_names: list[str] | None = None) -> dict[str, Any]:
    """Load and merge one or more friction scoring profiles (built-in names or YAML file paths).

    Always begins from `general` unless a custom standalone profile explicitly replaces everything.
    """
    profiles_dir = get_defaults_dir() / "profiles"
    requested = profile_names or ["general"]

    def _load_one(ref: str, seen: set[str]) -> dict[str, Any]:
        if ref in seen:
            return {}
        seen.add(ref)
        ref_path = Path(ref).expanduser()
        if ref_path.is_file():
            data = safe_load(ref_path.read_text(encoding="utf-8")) or {}
        else:
            builtin = profiles_dir / f"{ref}.yaml"
            if not builtin.is_file():
                available = ", ".join(list_builtin_profiles())
                raise FileNotFoundError(
                    f"Unknown friction profile '{ref}'. Built-in profiles: {available}"
                )
            data = safe_load(builtin.read_text(encoding="utf-8")) or {}

        parent_name = data.get("extends")
        if parent_name:
            parent = _load_one(str(parent_name), seen)
            return _merge_profiles(parent, data)
        return data

    merged: dict[str, Any] = _load_one("general", set())
    for name in requested:
        if name == "general":
            continue
        prof = _load_one(name, set())
        merged = _merge_profiles(merged, prof)
    return merged


def _merge_profiles(base: dict[str, Any], ext: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    out["name"] = ext.get("name", base.get("name", "general"))
    for dict_key in ("thresholds", "weights"):
        if dict_key in ext and isinstance(ext[dict_key], dict):
            out[dict_key] = {**base.get(dict_key, {}), **ext[dict_key]}
    for list_key in (
        "user_correction_patterns",
        "build_test_command_patterns",
        "error_patterns",
        "task_classifiers",
    ):
        base_list = list(base.get(list_key, []))
        ext_list = list(ext.get(list_key, []))
        if ext_list:
            out[list_key] = base_list + ext_list
    return out


def discover_copilot_homes(explicit_homes: list[str] | None = None) -> list[Path]:
    """Discover local GitHub Copilot CLI directories across Windows, WSL, macOS, and Linux.

    Supports:
    - Explicit `--copilot-home` paths (can be passed multiple times)
    - `COPILOT_HOME` environment variable
    - `TORTOISE_COPILOT_HOMES` (os.pathsep-delimited list for multi-environment setups)
    - Standard `~/.copilot`
    - When running inside WSL, optionally detects `/mnt/c/Users/<user>/.copilot` if present
    """
    candidates: list[Path] = []
    if explicit_homes:
        for item in explicit_homes:
            if item.strip():
                candidates.append(Path(item).expanduser())
    else:
        env_multi = os.environ.get("TORTOISE_COPILOT_HOMES", "").strip()
        if env_multi:
            for item in env_multi.split(os.pathsep):
                if item.strip():
                    candidates.append(Path(item).expanduser())

        env_home = os.environ.get("COPILOT_HOME", "").strip()
        if env_home:
            candidates.append(Path(env_home).expanduser())

        candidates.append(Path.home() / ".copilot")

        # Cross-environment detection when running under WSL
        if platform.system() == "Linux" and "microsoft" in platform.release().lower():
            win_user = os.environ.get("USERNAME") or os.environ.get("USER")
            if win_user:
                wsl_win_copilot = Path(f"/mnt/c/Users/{win_user}/.copilot")
                if wsl_win_copilot.exists():
                    candidates.append(wsl_win_copilot)

    unique: list[Path] = []
    seen: set[str] = set()
    for path in candidates:
        try:
            resolved = str(path.resolve())
        except OSError:
            resolved = str(path)
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def get_state_db_path(override: str | Path | None = None) -> Path:
    """Resolve path to local Tortoise SQLite state database."""
    if override:
        return Path(override).expanduser()
    env_db = os.environ.get("TORTOISE_STATE_DB")
    if env_db:
        return Path(env_db).expanduser()
    return DEFAULT_STATE_DB
