"""Layer 1 — Local secret & technical credential redaction (Gitleaks + built-in fallback)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from tortoise.config import get_default_gitleaks_config
from tortoise.models import RedactionHit

# Built-in defense-in-depth secret rules (mirrors defaults/gitleaks.toml)
BUILTIN_SECRET_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|\Z)"
        ),
        "[REDACTED_SECRET:PRIVATE_KEY]",
        "critical",
    ),
    (
        "JDBC_CREDENTIALS",
        re.compile(
            r"(?i)jdbc:[a-z0-9+.-]+://[^\s\"'<>`]+(?:password|pwd|user|uid)=[^\s\"'<>`&;]+"
        ),
        "[REDACTED_SECRET:JDBC_URI]",
        "high",
    ),
    (
        "DB_URI_CREDENTIALS",
        re.compile(
            r"(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|oracle)://[^:\s\"'<>`]+:[^@\s\"'<>`]+@[^\s\"'<>`]+"
        ),
        "[REDACTED_SECRET:DB_URI]",
        "high",
    ),
    (
        "URL_BASIC_AUTH",
        re.compile(
            r"(?i)((?:https?|git|ftp|sftp)://)(?!\[REDACTED_SECRET:)([^\s/\"'<>`]+:[^\s/\"'<>`]+)@(?=[A-Za-z0-9.-]+)"
        ),
        r"\1[REDACTED_SECRET:URL_AUTH]@",
        "high",
    ),
    (
        "JWT_TOKEN",
        re.compile(
            r"(?i)(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        ),
        "[REDACTED_SECRET:JWT]",
        "high",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_SECRET:GITHUB_TOKEN]",
        "high",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "[REDACTED_SECRET:AWS_KEY]",
        "high",
    ),
    (
        "VAULT_TOKEN",
        re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_SECRET:VAULT_TOKEN]",
        "high",
    ),
    (
        "AZURE_KEY",
        re.compile(r"(?i)(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{24,}"),
        "[REDACTED_SECRET:AZURE_KEY]",
        "high",
    ),
    (
        "AUTH_HEADER",
        re.compile(r"(?i)(Authorization\s*:\s*(?:Basic|Bearer|Token)\s+)[A-Za-z0-9._~+/=-]{12,}"),
        r"\1[REDACTED_SECRET:AUTH_CREDENTIAL]",
        "high",
    ),
    (
        "CONFIG_SECRET_PROPERTY",
        re.compile(
            r"(?i)((?:spring\.datasource\.password|spring\.security\.oauth2\.[^\s=:\"']*secret|"
            r"spring\.kafka\.properties\.sasl\.jaas\.config|datasource[._-]?password|db[._-]?password|"
            r"keystore[._-]?password|truststore[._-]?password|client[_-]?secret|signing[_-]?key|"
            r"encryption[_-]?key|api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|"
            r"auth[_-]?token|secret[_-]?key|passwd|password)[\"']?\s*[:=]\s*)"
            r"(?!\[REDACTED_|<|\$\{?[A-Za-z_]|os\.environ|process\.env|System\.getenv)"
            r"(?:\"[^\"\r\n]{6,}\"|'[^'\r\n]{6,}'|[^\s\"'`,;{}\[\]]{6,})"
        ),
        r"\1[REDACTED_SECRET:CONFIG_VALUE]",
        "high",
    ),
]


def find_gitleaks_binary(policy: dict[str, Any]) -> str | None:
    """Return resolved path to gitleaks CLI if available."""
    configured = str(policy.get("engines", {}).get("gitleaks_binary") or "gitleaks")
    return shutil.which(configured)


def redact_secrets(
    text: str,
    policy: dict[str, Any],
    location: str = "",
) -> tuple[str, list[RedactionHit], list[str], list[str]]:
    """Run Layer 1 secret redaction.

    Returns (redacted_text, hits, engines_used, missing_required_engines).
    """
    hits: list[RedactionHit] = []
    engines_used: list[str] = []
    missing_required: list[str] = []

    engines_cfg = policy.get("engines", {})
    require_gitleaks = bool(engines_cfg.get("require_gitleaks", False))
    gitleaks_bin = find_gitleaks_binary(policy)

    redacted = text

    # 1A. External Gitleaks CLI pass when installed
    if gitleaks_bin:
        gl_redacted, gl_hits, gl_ok = _run_gitleaks_cli(redacted, gitleaks_bin, engines_cfg, location)
        if gl_ok:
            engines_used.append("gitleaks")
            redacted = gl_redacted
            hits.extend(gl_hits)
        elif require_gitleaks:
            missing_required.append("gitleaks (execution failed)")
    elif require_gitleaks:
        missing_required.append("gitleaks")

    # 1B. Always run built-in deterministic secret scanner for defense-in-depth
    engines_used.append("builtin_secrets")
    for entity_type, pattern, replacement, severity in BUILTIN_SECRET_RULES:
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        redacted = pattern.sub(replacement, redacted)
        for _ in matches:
            hits.append(
                RedactionHit(
                    layer="layer1_secrets",
                    entity_type=entity_type,
                    severity=severity,
                    replacement=replacement if not replacement.startswith("\\1") else f"[REDACTED_SECRET:{entity_type}]",
                    detector="builtin_secrets",
                    location=location,
                    action="quarantined" if severity == "critical" else "redacted",
                )
            )

    return redacted, hits, engines_used, missing_required


def _run_gitleaks_cli(
    text: str,
    gitleaks_bin: str,
    engines_cfg: dict[str, Any],
    location: str,
) -> tuple[str, list[RedactionHit], bool]:
    """Execute `gitleaks detect --no-git` on a temporary file in a private directory."""
    if not text.strip():
        return text, [], True

    cfg_override = str(engines_cfg.get("gitleaks_config") or "").strip()
    if cfg_override:
        candidate_cfg = Path(cfg_override).expanduser()
        cfg_path = candidate_cfg if candidate_cfg.is_file() else get_default_gitleaks_config()
    else:
        cfg_path = get_default_gitleaks_config()

    hits: list[RedactionHit] = []
    try:
        with tempfile.TemporaryDirectory(prefix="tortoise_gl_") as tmpdir:
            tmp_path = Path(tmpdir)
            target_file = tmp_path / "payload.txt"
            report_file = tmp_path / "report.json"
            target_file.write_text(text, encoding="utf-8")

            cmd = [
                gitleaks_bin,
                "detect",
                "--no-git",
                "--source",
                str(target_file),
                "--report-format",
                "json",
                "--report-path",
                str(report_file),
                "--exit-code",
                "0",
            ]
            if cfg_path.is_file():
                cmd.extend(["--config", str(cfg_path)])

            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode not in (0, 1):
                return text, [], False

            if not report_file.is_file():
                return text, [], True

            raw_json = report_file.read_text(encoding="utf-8").strip()
            if not raw_json or raw_json == "null":
                return text, [], True

            findings = json.loads(raw_json)
            if not isinstance(findings, list):
                return text, [], True

            redacted = text
            # Sort longest secrets first to avoid partial substring overlaps
            secrets_to_mask: list[tuple[str, str]] = []
            for item in findings:
                if not isinstance(item, dict):
                    continue
                secret_val = str(item.get("Secret") or item.get("Match") or "")
                rule_id = str(item.get("RuleID") or "GITLEAKS_SECRET").upper()
                if secret_val:
                    secrets_to_mask.append((secret_val, rule_id))

            secrets_to_mask.sort(key=lambda pair: len(pair[0]), reverse=True)
            for secret_val, rule_id in secrets_to_mask:
                if secret_val in redacted:
                    placeholder = f"[REDACTED_SECRET:{rule_id}]"
                    redacted = redacted.replace(secret_val, placeholder)
                    severity = "critical" if "PRIVATE" in rule_id else "high"
                    hits.append(
                        RedactionHit(
                            layer="layer1_secrets",
                            entity_type=rule_id,
                            severity=severity,
                            replacement=placeholder,
                            detector="gitleaks",
                            location=location,
                            action="quarantined" if severity == "critical" else "redacted",
                        )
                    )
            return redacted, hits, True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return text, [], False
