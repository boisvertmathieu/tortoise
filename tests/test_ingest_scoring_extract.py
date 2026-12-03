"""Tests for Copilot CLI session ingestion, 0-token friction scoring, and skeletal extraction."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tortoise.config import load_policy, load_profile
from tortoise.extract import extract_condensate
from tortoise.ingest import discover_sessions, load_session_data
from tortoise.scoring import resolve_primary_target, score_session
from tortoise.state import StateStore


def _create_mock_copilot_home(root: Path) -> Path:
    copilot_home = root / ".copilot"
    copilot_home.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Create realistic session-store.db
    db_path = copilot_home / "session-store.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            summary TEXT,
            cwd TEXT,
            repository TEXT,
            branch TEXT,
            host_type TEXT,
            created_at TEXT,
            updated_at TEXT
        );
        CREATE TABLE turns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            user_message TEXT,
            assistant_response TEXT,
            created_at TEXT
        );
        CREATE TABLE checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            overview TEXT
        );
        CREATE TABLE session_files (
            session_id TEXT,
            file_path TEXT
        );
        """
    )
    conn.execute(
        "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "sess-skill-01",
            "Refactor REST controller tests",
            "/workspace/demo-service",
            "org/demo-service",
            "feat/tests",
            "wsl",
            now_iso,
            now_iso,
        ),
    )
    conn.execute(
        "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "sess-missing-02",
            "Create Kubernetes Helm deployment manifest",
            "/workspace/infra-repo",
            "org/infra-repo",
            "main",
            "windows",
            now_iso,
            now_iso,
        ),
    )
    conn.execute(
        "INSERT INTO turns (session_id, user_message, assistant_response, created_at) VALUES (?, ?, ?, ?)",
        ("sess-skill-01", "Add WebMvcTest coverage for OrderController", "Added tests.", now_iso),
    )
    conn.commit()
    conn.close()

    # 2. Create granular events.jsonl for sess-skill-01 (with skill friction + compaction + Spring error)
    s1_dir = copilot_home / "session-state" / "sess-skill-01"
    s1_dir.mkdir(parents=True, exist_ok=True)
    s1_events = [
        {"type": "session.start", "timestamp": now_iso, "data": {"cwd": "/workspace/demo-service"}},
        {"type": "skill.invoked", "timestamp": now_iso, "data": {"skillName": "test-writer"}},
        {"type": "tool.execution_start", "id": "c1", "timestamp": now_iso, "data": {"toolName": "bash", "command": "mvn test"}},
        {
            "type": "tool.execution_complete",
            "parentId": "c1",
            "timestamp": now_iso,
            "data": {
                "toolName": "bash",
                "success": False,
                "result": {"content": "NoSuchBeanDefinitionException: No qualifying bean of type OrderService"},
            },
        },
        {"type": "user.message", "timestamp": now_iso, "data": {"content": "No, that failed because @WebMvcTest needs @MockitoBean."}},
        {"type": "tool.execution_start", "id": "c2", "timestamp": now_iso, "data": {"toolName": "bash", "command": "mvn test"}},
        {
            "type": "tool.execution_complete",
            "parentId": "c2",
            "timestamp": now_iso,
            "data": {"toolName": "bash", "success": False, "result": {"content": "AssertionFailedError: expected 201 but was 400"}},
        },
        {"type": "user.message", "timestamp": now_iso, "data": {"content": "Non, tu as oublié le header Idempotency-Key."}},
        {"type": "session.compaction_start", "timestamp": now_iso, "data": {"tokensBefore": 92000}},
    ]
    (s1_dir / "events.jsonl").write_text(
        "\n".join(json.dumps(e) for e in s1_events) + "\n", encoding="utf-8"
    )

    # 3. Create events.jsonl for sess-missing-02 (no skill invoked, repeated CI/K8s friction)
    s2_dir = copilot_home / "session-state" / "sess-missing-02"
    s2_dir.mkdir(parents=True, exist_ok=True)
    s2_events = [
        {"type": "user.message", "timestamp": now_iso, "data": {"content": "Build a kubernetes helm chart and dockerfile for CI/CD"}},
        {"type": "tool.execution_start", "id": "k1", "timestamp": now_iso, "data": {"toolName": "shell", "command": "helm template ./chart"}},
        {"type": "tool.execution_complete", "parentId": "k1", "timestamp": now_iso, "data": {"toolName": "shell", "success": False, "result": {"content": "YAML parse error in Dockerfile / helm template"}}},
        {"type": "user.message", "timestamp": now_iso, "data": {"content": "Still failing, please fix the indentation."}},
    ]
    (s2_dir / "events.jsonl").write_text(
        "\n".join(json.dumps(e) for e in s2_events) + "\n", encoding="utf-8"
    )
    return copilot_home


class TestIngestScoringExtract(unittest.TestCase):
    def test_discover_score_extract_and_state_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copilot_home = _create_mock_copilot_home(root)

            sessions = discover_sessions([copilot_home], since="7d")
            self.assertEqual(len(sessions), 2)

            filtered = discover_sessions([copilot_home], repo_filter="demo-service")
            self.assertEqual(len(filtered), 1)
            self.assertEqual(filtered[0].session_id, "sess-skill-01")

            # Score with general + jvm-spring profile
            profile = load_profile(["general", "jvm-spring"])
            s1_data = load_session_data(filtered[0])
            s1_score = score_session(s1_data, profile)
            self.assertEqual(s1_score.priority, "high")
            self.assertEqual(s1_score.skills_invoked, ["test-writer"])
            self.assertEqual(s1_score.compaction_count, 1)
            self.assertEqual(s1_score.user_correction_count, 2)  # 1 EN + 1 FR
            codes = {s.code for s in s1_score.signals}
            self.assertIn("SKILL_TOOL_FAILURE", codes)
            self.assertIn("SKILL_USER_CORRECTION", codes)
            self.assertIn("BUILD_TEST_RETRY_LOOP", codes)
            self.assertIn("CONTEXT_COMPACTION_OVERLOAD", codes)
            self.assertIn("ERROR_SPRING_CONTEXT_BEAN_ERROR", codes)

            t_type, t_name = resolve_primary_target(s1_score)
            self.assertEqual((t_type, t_name), ("skill", "test-writer"))

            # Score second session with stack-agnostic general profile -> missing skill opportunity
            general_profile = load_profile(["general"])
            s2_meta = [s for s in sessions if s.session_id == "sess-missing-02"][0]
            s2_score = score_session(load_session_data(s2_meta), general_profile)
            s2_codes = {s.code for s in s2_score.signals}
            self.assertIn("MISSING_SKILL_OPPORTUNITY", s2_codes)
            self.assertEqual(resolve_primary_target(s2_score)[0], "missing_skill")

            # Extraction bounds & hashing
            policy = load_policy()
            cond = extract_condensate(s1_data, s1_score, profile, policy)
            self.assertNotEqual(cond.session_id_hash, "sess-skill-01")
            self.assertEqual(len(cond.failed_commands), 1)  # deduplicated `mvn test`
            self.assertGreaterEqual(len(cond.user_corrections), 2)

            # Persist to local state DB
            store = StateStore(root / "state.db")
            store.upsert_session(filtered[0], s1_score, t_type, t_name)
            listed = store.list_sessions(min_score=5.0)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["target_name"], "test-writer")

    def test_multi_skill_attribution_and_long_events_tail_timestamp(self) -> None:
        from datetime import timedelta
        from tortoise.models import EventRecord, SessionData, SessionMeta

        # 1. Multi-skill session: first skill clean, second skill fails -> attribute to second skill
        profile = load_profile(["general"])
        meta = SessionMeta(session_id="sess-multi", source_home="/tmp/.copilot")
        events = [
            EventRecord(event_type="skill.invoked", data={"skillName": "clean-skill"}),
            EventRecord(
                event_type="tool.execution_complete",
                data={"toolName": "bash", "success": True, "result": {"content": "ok"}},
            ),
            EventRecord(event_type="skill.invoked", data={"skillName": "flaky-skill"}),
            EventRecord(
                event_type="tool.execution_complete",
                data={"toolName": "bash", "success": False, "result": {"content": "TypeError: failed"}},
            ),
            EventRecord(
                event_type="tool.execution_complete",
                data={"toolName": "bash", "success": False, "result": {"content": "TypeError: failed"}},
            ),
            EventRecord(event_type="user.message", data={"content": "No, that failed again."}),
        ]
        score = score_session(SessionData(meta=meta, events=events), profile)
        self.assertEqual(resolve_primary_target(score), ("skill", "flaky-skill"))

        # 2. Long events.jsonl (>60 lines) where start is 45d old and tail is recent
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".copilot"
            sdir = home / "session-state" / "sess-long-resumed"
            sdir.mkdir(parents=True)
            old_iso = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
            recent_iso = datetime.now(timezone.utc).isoformat()
            lines = [
                json.dumps({"type": "session.start", "timestamp": old_iso, "data": {"cwd": "/work"}})
            ]
            for i in range(60):
                lines.append(
                    json.dumps({"type": "user.message", "timestamp": old_iso, "data": {"content": f"step {i}"}})
                )
            lines.append(
                json.dumps({"type": "user.message", "timestamp": recent_iso, "data": {"content": "resumed today"}})
            )
            ev_file = sdir / "events.jsonl"
            ev_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            found = discover_sessions([home], since="7d")
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].session_id, "sess-long-resumed")


if __name__ == "__main__":
    unittest.main()
