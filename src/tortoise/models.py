"""Core data models for Tortoise."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class SessionMeta:
    """Metadata for a local GitHub Copilot CLI session."""

    session_id: str
    source_home: str
    summary: str = ""
    cwd: str = ""
    repository: str = ""
    branch: str = ""
    host_type: str = ""
    created_at: str = ""
    updated_at: str = ""
    events_path: str = ""
    turn_count: int = 0
    files_touched: list[str] = field(default_factory=list)


@dataclass
class EventRecord:
    """Single chronological event from Copilot CLI `events.jsonl`."""

    event_type: str
    timestamp: str = ""
    event_id: str = ""
    parent_id: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class TurnRecord:
    """High-level conversational turn from `session-store.db` or derived from events."""

    turn_index: int
    user_message: str = ""
    assistant_response: str = ""
    timestamp: str = ""


@dataclass
class SessionData:
    """Full in-memory view of a local session prior to extraction & anonymization."""

    meta: SessionMeta
    events: list[EventRecord] = field(default_factory=list)
    turns: list[TurnRecord] = field(default_factory=list)
    checkpoints: list[str] = field(default_factory=list)


@dataclass
class FrictionSignal:
    """Single objective friction indicator detected with zero LLM tokens."""

    code: str
    category: str
    weight: float
    description: str
    target_type: str = "general"  # skill | agent | missing_skill | general
    target_name: str = ""
    evidence_count: int = 1
    sample: str = ""


@dataclass
class FrictionScore:
    """Aggregated friction evaluation for one session."""

    session_id: str
    total_score: float
    priority: str  # high | medium | low | none
    skills_invoked: list[str] = field(default_factory=list)
    agents_invoked: list[str] = field(default_factory=list)
    failed_tools: dict[str, int] = field(default_factory=dict)
    compaction_count: int = 0
    user_correction_count: int = 0
    signals: list[FrictionSignal] = field(default_factory=list)
    inferred_domain: str = "general"
    inferred_task_tags: list[str] = field(default_factory=list)


@dataclass
class SessionCondensate:
    """Bounded skeletal representation extracted from a session before anonymization."""

    session_id_hash: str
    raw_session_id: str
    target_type: str  # skill | agent | missing_skill | general
    target_name: str
    friction_score: float
    inferred_domain: str
    skills_invoked: list[str] = field(default_factory=list)
    agents_invoked: list[str] = field(default_factory=list)
    signals: list[dict[str, Any]] = field(default_factory=list)
    failed_commands: list[str] = field(default_factory=list)
    error_signatures: list[str] = field(default_factory=list)
    user_corrections: list[str] = field(default_factory=list)
    compaction_count: int = 0
    context_summary: str = ""


@dataclass
class RedactionHit:
    """Audit record for a single detected/redacted sensitive item (stores NO raw secret)."""

    layer: str  # layer1_secrets | layer2_pii | layer3_policy | layer4_verify
    entity_type: str
    severity: str  # critical | high | medium | info
    replacement: str
    detector: str
    location: str = ""
    action: str = "redacted"  # redacted | quarantined | blocked | defanged


@dataclass
class RedactionReport:
    """Audit summary for the 4-layer privacy pipeline."""

    passed: bool
    quarantined: bool
    engines_used: list[str] = field(default_factory=list)
    missing_required_engines: list[str] = field(default_factory=list)
    hits: list[RedactionHit] = field(default_factory=list)
    quarantine_reasons: list[str] = field(default_factory=list)
    prompt_injection_warnings: list[str] = field(default_factory=list)
    counts_by_layer: dict[str, int] = field(default_factory=dict)
    counts_by_entity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SanitizedBundle:
    """Final anonymized Markdown bundle ready for human Pre-Flight review."""

    bundle_id: str
    target_type: str
    target_name: str
    session_count: int
    quarantined_session_count: int
    estimated_tokens: int
    nonce: str
    markdown: str
    report: RedactionReport
    included_session_ids: list[str] = field(default_factory=list)
    quarantined_session_ids: list[str] = field(default_factory=list)


@dataclass
class AnalysisProposal:
    """Structured improvement output parsed from Copilot CLI."""

    target_type: str  # skill | agent | new_skill | new_agent
    target_name: str
    target_path: str
    root_cause_diagnosis: str
    proposed_changes_summary: str
    unified_diff: str
    synthetic_eval_yaml: str
    raw_response: str
    model_used: str = ""


@dataclass
class LintFinding:
    """Single finding from the deterministic SKILL.md / .agent.md security & schema linter."""

    file_path: str
    rule_id: str
    severity: str  # error | warning | info
    message: str
    line: int = 0
