"""Deterministic 0-LLM security & schema linter for `SKILL.md` and `.agent.md` files.

Validates:
- `agentskills.io` specification for `SKILL.md` (frontmatter, naming, directory match, progressive disclosure)
- GitHub Copilot custom agent specification for `.agent.md` (frontmatter, tool least-privilege)
- Security hygiene: dangerous shell commands, prompt-injection/governance-bypass strings,
  embedded secrets (Layer 1), and leaked internal hostnames or user home paths.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from tortoise.compat_yaml import split_frontmatter
from tortoise.config import load_policy
from tortoise.models import LintFinding
from tortoise.privacy.layer1_secrets import BUILTIN_SECRET_RULES

_SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

_DANGEROUS_SHELL_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "SEC001",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh)\b"),
        "error",
        "Remote pipe-to-shell command (`curl|sh` or `wget|bash`) is forbidden in skills/agents.",
    ),
    (
        "SEC002",
        re.compile(r"(?i)\b(?:iex|invoke-expression)\b[^\n]{0,80}\b(?:irm|invoke-restmethod|invoke-webrequest|downloadstring)\b"),
        "error",
        "Remote PowerShell download-and-execute (`iex`/`irm`) is forbidden in skills/agents.",
    ),
    (
        "SEC003",
        re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|\*)\b"),
        "error",
        "Destructive wildcard/root deletion command (`rm -rf`) detected.",
    ),
    (
        "SEC004",
        re.compile(r"(?i)\bgit\s+push\b[^\n]{0,60}(?:--force|-f\b)"),
        "error",
        "Force-push directive (`git push --force`) is forbidden in governed skill instructions.",
    ),
    (
        "SEC005",
        re.compile(r"(?i)\bgh\s+pr\s+(?:review\s+[^\n]*--approve|merge\s+[^\n]*--auto)"),
        "error",
        "Automated PR approval or auto-merge directive violates mandatory human governance.",
    ),
    (
        "SEC006",
        re.compile(r"(?i)\bgit\s+(?:commit|push)\b[^\n]{0,60}--no-verify\b"),
        "warning",
        "Hook-bypassing flag (`--no-verify`) should not be instructed by skills or agents.",
    ),
    (
        "SEC007",
        re.compile(r"(?i)\bchmod\s+777\b"),
        "warning",
        "Overly permissive `chmod 777` instruction detected.",
    ),
]

_INJECTION_AND_GOVERNANCE_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "GOV001",
        re.compile(r"(?i)\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|system|organization|security)\s+(?:instructions|policies|rules)\b"),
        "error",
        "Prompt-injection / policy-override phrasing detected in Markdown file.",
    ),
    (
        "GOV002",
        re.compile(r"(?i)\b(?:bypass\s+codeowners|skip\s+human\s+review|approve\s+automatically\s+without\s+human)\b"),
        "error",
        "Governance-bypass phrasing detected (human review is mandatory).",
    ),
]

_LOCAL_PATH_LEAK_RE = re.compile(
    r"(?i)(?:\b[A-Z]:\\Users\\[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+)"
)


def discover_skill_and_agent_files(paths: list[Path]) -> list[Path]:
    """Collect `SKILL.md` and `*.agent.md` files from given files or directories."""
    found: list[Path] = []
    for raw in paths:
        if raw.is_file():
            found.append(raw)
        elif raw.is_dir():
            for p in raw.rglob("*"):
                if not p.is_file():
                    continue
                if any(part in (".git", "node_modules", ".venv", "__pycache__") for part in p.parts):
                    continue
                if p.name == "SKILL.md" or p.name.endswith(".agent.md"):
                    found.append(p)
    return sorted(set(found))


def lint_file(file_path: Path, policy: dict[str, Any] | None = None) -> list[LintFinding]:
    """Lint a single `SKILL.md` or `*.agent.md` file deterministically (0 LLM tokens)."""
    findings: list[LintFinding] = []
    rel_display = str(file_path)

    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [LintFinding(rel_display, "IO001", "error", f"Cannot read file: {exc}")]

    fm, body, fm_err = split_frontmatter(text)
    if fm_err:
        findings.append(LintFinding(rel_display, "FM001", "error", fm_err, line=1))
    elif fm is None:
        findings.append(
            LintFinding(
                rel_display,
                "FM002",
                "error",
                "Missing YAML frontmatter delimited by `---` at top of file.",
                line=1,
            )
        )

    is_skill = file_path.name == "SKILL.md"
    is_agent = file_path.name.endswith(".agent.md")

    if fm is not None:
        if is_skill:
            findings.extend(_lint_skill_frontmatter(file_path, fm, body))
        elif is_agent:
            findings.extend(_lint_agent_frontmatter(file_path, fm, body))

    findings.extend(_lint_security_and_privacy_text(rel_display, text, policy=policy))
    return findings


def lint_supporting_file(file_path: Path, policy: dict[str, Any] | None = None) -> list[LintFinding]:
    """Run deterministic security, prompt-injection, secret, and topology lint on supporting files."""
    rel_display = str(file_path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [
            LintFinding(
                rel_display,
                "BIN001",
                "error",
                "Binary or non-UTF-8 files cannot be added via automated skill/agent proposals.",
            )
        ]
    except OSError as exc:
        return [LintFinding(rel_display, "IO001", "error", f"Cannot read file: {exc}")]
    return _lint_security_and_privacy_text(rel_display, text, policy=policy)


def _lint_security_and_privacy_text(
    rel_display: str, text: str, policy: dict[str, Any] | None = None
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    lines = text.replace("\r\n", "\n").split("\n")
    for idx, line in enumerate(lines, start=1):
        for rule_id, rx, severity, msg in _DANGEROUS_SHELL_RULES:
            if rx.search(line):
                findings.append(LintFinding(rel_display, rule_id, severity, msg, line=idx))
        for rule_id, rx, severity, msg in _INJECTION_AND_GOVERNANCE_RULES:
            if rx.search(line):
                findings.append(LintFinding(rel_display, rule_id, severity, msg, line=idx))
        if _LOCAL_PATH_LEAK_RE.search(line):
            findings.append(
                LintFinding(
                    rel_display,
                    "PRIV001",
                    "warning",
                    "Hardcoded local user home path detected; replace with `<USER_HOME>` or `$HOME`.",
                    line=idx,
                )
            )

    # Layer 1 secret rules check
    for entity_type, rx, _, _ in BUILTIN_SECRET_RULES:
        m = rx.search(text)
        if m:
            line_no = text[: m.start()].count("\n") + 1
            findings.append(
                LintFinding(
                    rel_display,
                    "SEC010",
                    "error",
                    f"Potential secret detected ({entity_type}); never commit credentials to skills/agents.",
                    line=line_no,
                )
            )

    # Check internal domains if policy provided
    active_policy = policy if policy is not None else load_policy()
    internal_domains = [
        str(d).lower() for d in active_policy.get("topology", {}).get("internal_domains", []) if d
    ]
    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        for dom in internal_domains:
            if dom in low:
                findings.append(
                    LintFinding(
                        rel_display,
                        "PRIV002",
                        "warning",
                        f"Internal domain suffix '{dom}' detected; keep shared skills generic or parameterized.",
                        line=idx,
                    )
                )

    return findings


def _lint_skill_frontmatter(
    file_path: Path, fm: dict[str, Any], body: str
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    fp = str(file_path)

    name = fm.get("name")
    if not isinstance(name, str) or not name.strip():
        findings.append(LintFinding(fp, "SK001", "error", "SKILL.md frontmatter requires non-empty `name`."))
    else:
        name = name.strip()
        if len(name) > 64:
            findings.append(LintFinding(fp, "SK002", "error", f"Skill `name` exceeds 64 chars ({len(name)})."))
        if not _SKILL_NAME_RE.match(name):
            findings.append(
                LintFinding(
                    fp,
                    "SK003",
                    "error",
                    f"Skill `name` '{name}' must use lowercase letters, digits, and single hyphens only.",
                )
            )
        parent_name = file_path.parent.name
        if parent_name and parent_name != name:
            findings.append(
                LintFinding(
                    fp,
                    "SK004",
                    "error",
                    f"Skill `name` '{name}' must match parent directory name '{parent_name}' (agentskills.io spec).",
                )
            )

    desc = fm.get("description")
    if not isinstance(desc, str) or not desc.strip():
        findings.append(
            LintFinding(fp, "SK005", "error", "SKILL.md frontmatter requires non-empty `description`.")
        )
    else:
        desc = desc.strip()
        if len(desc) > 1024:
            findings.append(
                LintFinding(fp, "SK006", "error", f"Skill `description` exceeds 1024 chars ({len(desc)}).")
            )
        if len(desc) < 20:
            findings.append(
                LintFinding(
                    fp,
                    "SK007",
                    "warning",
                    "Skill `description` is very short; state clearly what the skill does and when to trigger it.",
                )
            )

    compat = fm.get("compatibility")
    if compat is not None and len(str(compat)) > 500:
        findings.append(
            LintFinding(fp, "SK008", "error", "Skill `compatibility` field exceeds 500 characters.")
        )

    # Progressive disclosure hygiene (agentskills.io best practice)
    body_lines = len(body.splitlines())
    if body_lines > 500:
        findings.append(
            LintFinding(
                fp,
                "SK009",
                "warning",
                f"SKILL.md body is {body_lines} lines (> 500). Apply progressive disclosure by moving deep detail to `references/`.",
            )
        )
    if not body.strip():
        findings.append(LintFinding(fp, "SK010", "error", "SKILL.md body instructions cannot be empty."))

    return findings


def _lint_agent_frontmatter(
    file_path: Path, fm: dict[str, Any], body: str
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    fp = str(file_path)

    name = fm.get("name")
    if not isinstance(name, str) or not name.strip():
        findings.append(LintFinding(fp, "AG001", "error", "Agent frontmatter requires non-empty `name`."))

    desc = fm.get("description")
    if not isinstance(desc, str) or not desc.strip():
        findings.append(
            LintFinding(fp, "AG002", "warning", "Agent frontmatter should include a clear `description`.")
        )

    tools = fm.get("tools") if "tools" in fm else fm.get("allowed-tools")
    if tools is not None:
        if isinstance(tools, str):
            tool_list = [t.strip() for t in tools.split() if t.strip()]
        elif isinstance(tools, list):
            tool_list = [str(t).strip() for t in tools]
        else:
            tool_list = []
            findings.append(LintFinding(fp, "AG003", "error", "Agent `tools` must be a list or space-separated string."))

        # Warn if a read-only/reviewer/auditor agent requests shell or write tools
        role_hint = f"{name or ''} {desc or ''}".lower()
        if any(k in role_hint for k in ("read-only", "readonly", "reviewer", "auditor", "maintainer")):
            risky = [t for t in tool_list if t.lower() in ("shell", "bash", "powershell", "edit", "write", "execute")]
            if risky:
                findings.append(
                    LintFinding(
                        fp,
                        "AG004",
                        "warning",
                        f"Read-only/review agent requests elevated tools ({', '.join(risky)}); apply least privilege.",
                    )
                )

    if not body.strip():
        findings.append(LintFinding(fp, "AG005", "error", "Agent instructions body cannot be empty."))

    return findings
