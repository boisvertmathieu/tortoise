"""Local SQLite state registry (`~/.tortoise/state.db`) for indexed sessions and quarantine logs.

Only operational metadata, hashed IDs, and friction scores are persisted here.
Raw transcripts and detected PII values are NEVER written into this database.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from tortoise.models import FrictionScore, SessionMeta

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS indexed_sessions (
    session_id TEXT PRIMARY KEY,
    session_id_hash TEXT NOT NULL,
    source_home TEXT NOT NULL,
    events_path TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    friction_score REAL NOT NULL DEFAULT 0.0,
    priority TEXT NOT NULL DEFAULT 'none',
    target_type TEXT NOT NULL DEFAULT 'general',
    target_name TEXT NOT NULL DEFAULT '',
    inferred_domain TEXT NOT NULL DEFAULT 'general',
    skills_json TEXT NOT NULL DEFAULT '[]',
    agents_json TEXT NOT NULL DEFAULT '[]',
    signals_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    quarantine_reason TEXT NOT NULL DEFAULT '',
    last_scanned_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS quarantine_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id_hash TEXT NOT NULL,
    quarantined_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    entity_types_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS bundles (
    bundle_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_name TEXT NOT NULL,
    session_count INTEGER NOT NULL DEFAULT 0,
    quarantined_count INTEGER NOT NULL DEFAULT 0,
    estimated_tokens INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ready',
    bundle_path TEXT NOT NULL DEFAULT '',
    report_path TEXT NOT NULL DEFAULT '',
    session_ids_json TEXT NOT NULL DEFAULT '[]'
);
"""


def hash_session_id(session_id: str) -> str:
    """Return a non-reversible short SHA-256 identifier for audit references."""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:12]


class StateStore:
    """Wrapper around local SQLite state database."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(bundles)").fetchall()
            }
            if "session_ids_json" not in cols:
                conn.execute(
                    "ALTER TABLE bundles ADD COLUMN session_ids_json TEXT NOT NULL DEFAULT '[]'"
                )

    def upsert_session(
        self,
        meta: SessionMeta,
        score: FrictionScore,
        target_type: str,
        target_name: str,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        sid_hash = hash_session_id(meta.session_id)
        signals_payload = [
            {
                "code": s.code,
                "category": s.category,
                "weight": s.weight,
                "target_type": s.target_type,
                "target_name": s.target_name,
                "evidence_count": s.evidence_count,
            }
            for s in score.signals
        ]
        new_updated = meta.updated_at or meta.created_at
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT status, quarantine_reason, updated_at FROM indexed_sessions WHERE session_id = ?",
                (meta.session_id,),
            ).fetchone()
            status = str(existing["status"]) if existing else "pending"
            quarantine_reason = str(existing["quarantine_reason"]) if existing else ""
            if existing and status == "analyzed":
                prev_updated = str(existing["updated_at"] or "")
                if new_updated and prev_updated and new_updated > prev_updated:
                    status = "pending"

            conn.execute(
                """
                INSERT INTO indexed_sessions (
                    session_id, session_id_hash, source_home, events_path, updated_at,
                    friction_score, priority, target_type, target_name, inferred_domain,
                    skills_json, agents_json, signals_json, status, quarantine_reason, last_scanned_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    source_home = excluded.source_home,
                    events_path = excluded.events_path,
                    updated_at = excluded.updated_at,
                    friction_score = excluded.friction_score,
                    priority = excluded.priority,
                    target_type = excluded.target_type,
                    target_name = excluded.target_name,
                    inferred_domain = excluded.inferred_domain,
                    skills_json = excluded.skills_json,
                    agents_json = excluded.agents_json,
                    signals_json = excluded.signals_json,
                    status = excluded.status,
                    last_scanned_at = excluded.last_scanned_at
                """,
                (
                    meta.session_id,
                    sid_hash,
                    meta.source_home,
                    meta.events_path,
                    new_updated,
                    score.total_score,
                    score.priority,
                    target_type,
                    target_name,
                    score.inferred_domain,
                    json.dumps(score.skills_invoked),
                    json.dumps(score.agents_invoked),
                    json.dumps(signals_payload),
                    status,
                    quarantine_reason,
                    now,
                ),
            )

    def mark_quarantined(
        self, session_id: str, reason: str, entity_types: list[str]
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        sid_hash = hash_session_id(session_id)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE indexed_sessions
                SET status = 'quarantined', quarantine_reason = ?
                WHERE session_id = ?
                """,
                (reason, session_id),
            )
            conn.execute(
                """
                INSERT INTO quarantine_log (session_id_hash, quarantined_at, reason, entity_types_json)
                VALUES (?, ?, ?, ?)
                """,
                (sid_hash, now, reason, json.dumps(sorted(set(entity_types)))),
            )

    def mark_status(self, session_ids: list[str], status: str) -> None:
        if not session_ids:
            return
        with self._connect() as conn:
            conn.executemany(
                "UPDATE indexed_sessions SET status = ? WHERE session_id = ?",
                [(status, sid) for sid in session_ids],
            )

    def record_bundle(
        self,
        bundle_id: str,
        target_type: str,
        target_name: str,
        session_count: int,
        quarantined_count: int,
        estimated_tokens: int,
        bundle_path: str,
        report_path: str,
        status: str = "ready",
        session_ids: list[str] | None = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO bundles (
                    bundle_id, created_at, target_type, target_name,
                    session_count, quarantined_count, estimated_tokens,
                    status, bundle_path, report_path, session_ids_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bundle_id,
                    now,
                    target_type,
                    target_name,
                    session_count,
                    quarantined_count,
                    estimated_tokens,
                    status,
                    bundle_path,
                    report_path,
                    json.dumps(session_ids or []),
                ),
            )

    def get_bundle_session_ids(self, bundle_id: str) -> list[str]:
        """Return session IDs recorded when `bundle_id` was built locally."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT session_ids_json FROM bundles WHERE bundle_id = ?",
                (bundle_id,),
            ).fetchone()
            if not row or not row["session_ids_json"]:
                return []
            try:
                parsed = json.loads(str(row["session_ids_json"]))
                return [str(x) for x in parsed] if isinstance(parsed, list) else []
            except json.JSONDecodeError:
                return []

    def list_sessions(
        self,
        min_score: float = 0.0,
        status: str | None = None,
        target_name: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses = ["friction_score >= ?"]
        params: list[Any] = [min_score]
        if status:
            clauses.append("status = ?")
            params.append(status)
        if target_name:
            clauses.append("LOWER(target_name) = LOWER(?)")
            params.append(target_name)

        where = " AND ".join(clauses)
        query = (
            f"SELECT * FROM indexed_sessions WHERE {where} "
            f"ORDER BY friction_score DESC, updated_at DESC LIMIT ?"
        )
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def get_session_status_map(self) -> dict[str, dict[str, str]]:
        """Return `{session_id: {status, updated_at, source_home, events_path}}` for indexed sessions."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT session_id, status, updated_at, source_home, events_path FROM indexed_sessions"
            ).fetchall()
            return {
                str(r["session_id"]): {
                    "status": str(r["status"]),
                    "updated_at": str(r["updated_at"]),
                    "source_home": str(r["source_home"]),
                    "events_path": str(r["events_path"]),
                }
                for r in rows
            }

    def summary_counts(self) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM indexed_sessions GROUP BY status"
            ).fetchall()
            return {str(r["status"]): int(r["cnt"]) for r in rows}
