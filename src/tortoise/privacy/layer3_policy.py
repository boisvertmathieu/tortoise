"""Layer 3 — Organization topology, internal naming, path, and stacktrace allow-list redaction.

Uses sessionless, in-memory pseudonymization that stays consistent within a single bundle
for readability (e.g., `internal-host-1`, `com.example.domain_1.ClassA`, `[SERVICE_A]`)
and is discarded immediately after bundle generation (no mapping table is persisted).
"""

from __future__ import annotations

import re
from typing import Any

from tortoise.models import RedactionHit

_URL_RE = re.compile(
    r"https?://(?:\[REDACTED_SECRET:[^\]]+\]@|[^/\s\"'<>`@]+@)?([A-Za-z0-9._-]+(?::\d+)?)(/[^\s\"'<>`)\]]*)?",
    re.IGNORECASE,
)
_WIN_HOME_RE = re.compile(r"(?i)\b[A-Z]:\\Users\\[^\\\s\"'<>`]+")
_WSL_WIN_HOME_RE = re.compile(r"(?i)/mnt/[a-z]/Users/[^/\s\"'<>`]+")
_POSIX_HOME_RE = re.compile(r"(?:/Users|/home)/[^/\s\"'<>`]+")
_RFC1918_HOST_RE = re.compile(
    r"^(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?::\d+)?$"
)
_JAVA_FRAME_RE = re.compile(
    r"(\bat\s+)([a-zA-Z_][\w$]*(?:\.[a-zA-Z_][\w$]*){2,})(\([^)]*\))"
)


class SessionlessPolicyRedactor:
    """Applies `redaction-policy.yaml` Layer 3 rules with ephemeral in-memory pseudonyms."""

    def __init__(self, policy: dict[str, Any]) -> None:
        self.policy = policy
        topo = policy.get("topology", {})
        self.internal_domains = [str(d).lower() for d in topo.get("internal_domains", []) if d]
        self.internal_host_keywords = [
            str(k).lower() for k in topo.get("internal_host_keywords", []) if k
        ]
        self.internal_package_prefixes = [
            str(p) for p in topo.get("internal_package_prefixes", []) if p
        ]
        self.internal_service_names = [
            str(s) for s in topo.get("internal_service_names", []) if s
        ]
        self.stacktrace_allowlist = [
            str(a) for a in policy.get("stacktrace_allowlist", []) if a
        ]
        self.custom_patterns: list[tuple[str, re.Pattern[str], str, str]] = []
        for item in policy.get("custom_patterns", []):
            if isinstance(item, dict) and item.get("pattern"):
                try:
                    self.custom_patterns.append(
                        (
                            str(item.get("name", "CUSTOM_ENTITY")),
                            re.compile(str(item["pattern"])),
                            str(item.get("replacement", "[REDACTED_INTERNAL]")),
                            str(item.get("severity", "medium")),
                        )
                    )
                except re.error:
                    continue

        # Ephemeral per-run pseudonym maps (never persisted)
        self._host_map: dict[str, str] = {}
        self._pkg_map: dict[str, str] = {}
        self._svc_map: dict[str, str] = {}

    def _pseudo_host(self, host: str) -> str:
        key = host.lower()
        if key not in self._host_map:
            self._host_map[key] = f"internal-host-{len(self._host_map) + 1}"
        return self._host_map[key]

    def _pseudo_package(self, full_symbol: str) -> str:
        if full_symbol not in self._pkg_map:
            idx = len(self._pkg_map) + 1
            parts = full_symbol.split(".")
            tail = parts[-1] if parts and parts[-1][:1].isupper() else f"symbol_{idx}"
            if parts and parts[-1][:1].isupper():
                tail = f"Component{idx}"
            self._pkg_map[full_symbol] = f"com.example.internal_{idx}.{tail}"
        return self._pkg_map[full_symbol]

    def _pseudo_service(self, svc: str) -> str:
        key = svc.lower()
        if key not in self._svc_map:
            letter = chr(ord("A") + (len(self._svc_map) % 26))
            suffix = "" if len(self._svc_map) < 26 else str(len(self._svc_map) // 26)
            self._svc_map[key] = f"[SERVICE_{letter}{suffix}]"
        return self._svc_map[key]

    def _is_internal_host(self, host: str) -> bool:
        low = host.lower().split(":")[0]
        if low in ("localhost", "127.0.0.1", "example.com", "example.org", "github.com"):
            return False
        if _RFC1918_HOST_RE.match(host):
            return True
        if any(low.endswith(dom) for dom in self.internal_domains):
            return True
        if any(kw in low for kw in self.internal_host_keywords):
            return True
        return False

    def redact(self, text: str, location: str = "") -> tuple[str, list[RedactionHit]]:
        hits: list[RedactionHit] = []
        out = text

        # 3A. User home directory paths (Windows, WSL /mnt/c, macOS, Linux)
        for rx, repl in (
            (_WIN_HOME_RE, "<USER_HOME>"),
            (_WSL_WIN_HOME_RE, "<USER_HOME>"),
            (_POSIX_HOME_RE, "<USER_HOME>"),
        ):
            matches = list(rx.finditer(out))
            if matches:
                out = rx.sub(repl, out)
                for _ in matches:
                    hits.append(
                        RedactionHit(
                            layer="layer3_policy",
                            entity_type="LOCAL_USER_PATH",
                            severity="medium",
                            replacement=repl,
                            detector="policy_paths",
                            location=location,
                        )
                    )

        # 3B. Internal URLs & hostnames
        def _url_repl(match: re.Match[str]) -> str:
            host = match.group(1)
            if self._is_internal_host(host):
                pseudo = self._pseudo_host(host)
                auth_prefix = (
                    "[REDACTED_SECRET:URL_AUTH]@"
                    if "[REDACTED_SECRET:URL_AUTH]@" in match.group(0)
                    else ""
                )
                repl_url = f"https://{auth_prefix}{pseudo}/"
                hits.append(
                    RedactionHit(
                        layer="layer3_policy",
                        entity_type="INTERNAL_URL",
                        severity="high",
                        replacement=repl_url,
                        detector="policy_topology",
                        location=location,
                    )
                )
                return repl_url
            return match.group(0)

        out = _URL_RE.sub(_url_repl, out)

        # Bare internal hostnames matching internal_domains (without http:// prefix;
        # negative lookahead prevents matching Java packages like `com.internal.payments`)
        for dom in self.internal_domains:
            dom_re = re.compile(
                rf"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*{re.escape(dom)}(?!\.[A-Za-z0-9_])\b",
                re.IGNORECASE,
            )

            def _bare_dom_repl(m: re.Match[str]) -> str:
                pseudo = self._pseudo_host(m.group(0))
                hits.append(
                    RedactionHit(
                        layer="layer3_policy",
                        entity_type="INTERNAL_HOST",
                        severity="high",
                        replacement=pseudo,
                        detector="policy_topology",
                        location=location,
                    )
                )
                return pseudo

            out = dom_re.sub(_bare_dom_repl, out)

        # 3C. Stacktrace allow-list filtering (run before generic package replacement
        # so source filenames in parentheses like `(InternalService.java:42)` are also masked)
        if self.stacktrace_allowlist:
            def _frame_repl(match: re.Match[str]) -> str:
                lead, symbol, parens = match.group(1), match.group(2), match.group(3)
                if any(symbol.startswith(allowed) for allowed in self.stacktrace_allowlist):
                    return match.group(0)
                if symbol.startswith("com.example."):
                    return match.group(0)
                pseudo = self._pseudo_package(symbol)
                hits.append(
                    RedactionHit(
                        layer="layer3_policy",
                        entity_type="PROPRIETARY_STACK_FRAME",
                        severity="info",
                        replacement=f"{lead}{pseudo}(RedactedSource)",
                        detector="policy_stacktrace_allowlist",
                        location=location,
                    )
                )
                return f"{lead}{pseudo}(RedactedSource)"

            out = _JAVA_FRAME_RE.sub(_frame_repl, out)

        # 3D. Internal package / namespace prefixes
        for prefix in self.internal_package_prefixes:
            pkg_re = re.compile(rf"\b{re.escape(prefix)}[A-Za-z0-9_$.]+\b")

            def _pkg_repl(m: re.Match[str]) -> str:
                pseudo = self._pseudo_package(m.group(0))
                hits.append(
                    RedactionHit(
                        layer="layer3_policy",
                        entity_type="INTERNAL_PACKAGE",
                        severity="medium",
                        replacement=pseudo,
                        detector="policy_namespaces",
                        location=location,
                    )
                )
                return pseudo

            out = pkg_re.sub(_pkg_repl, out)

        # 3E. Configured internal service names
        for svc in self.internal_service_names:
            svc_re = re.compile(rf"\b{re.escape(svc)}\b", re.IGNORECASE)
            matches = list(svc_re.finditer(out))
            if matches:
                pseudo = self._pseudo_service(svc)
                out = svc_re.sub(pseudo, out)
                for _ in matches:
                    hits.append(
                        RedactionHit(
                            layer="layer3_policy",
                            entity_type="INTERNAL_SERVICE",
                            severity="medium",
                            replacement=pseudo,
                            detector="policy_services",
                            location=location,
                        )
                    )

        # 3F. Custom deterministic regex recognizers from policy
        for name, rx, repl, severity in self.custom_patterns:
            matches = list(rx.finditer(out))
            if matches:
                out = rx.sub(repl, out)
                for _ in matches:
                    hits.append(
                        RedactionHit(
                            layer="layer3_policy",
                            entity_type=name,
                            severity=severity,
                            replacement=repl,
                            detector="policy_custom_pattern",
                            location=location,
                            action="quarantined" if severity == "critical" else "redacted",
                        )
                    )

        return out, hits
