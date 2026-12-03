"""Read-only ingestion of GitHub Copilot CLI local sessions (`session-store.db` + `events.jsonl`)."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from tortoise.models import EventRecord, SessionData, SessionMeta, TurnRecord


def parse_since(since: str | None) -> datetime | None:
    """Parse a `--since` filter (`7d`, `24h`, `2026-01-15`, or ISO-8601 timestamp)."""
    if not since:
        return None
    val = since.strip()
    rel = re.fullmatch(r"(\d+)\s*([dDhHmM])", val)
    if rel:
        amount = int(rel.group(1))
        unit = rel.group(2).lower()
        now = datetime.now(timezone.utc)
        if unit == "d":
            return now - timedelta(days=amount)
        if unit == "h":
            return now - timedelta(hours=amount)
        if unit == "m":
            return now - timedelta(minutes=amount)
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError as exc:
        raise ValueError(
            f"Invalid --since value '{since}'. Use e.g. '7d', '24h', or 'YYYY-MM-DD'."
        ) from exc


def _parse_timestamp(raw: Any) -> datetime | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        # Handle milliseconds vs seconds epoch
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OSError, ValueError):
            return None
    text = str(raw).strip()
    if text.isdigit():
        return _parse_timestamp(int(text))
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    try:
        uri = f"file:{db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    try:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(row["name"]) for row in rows}
    except sqlite3.Error:
        return set()


def _existing_tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {str(row["name"]) for row in rows}


def _first_present(row: sqlite3.Row, columns: set[str], candidates: tuple[str, ...]) -> str:
    for col in candidates:
        if col in columns and row[col] is not None:
            return str(row[col])
    return ""


def discover_sessions(
    copilot_homes: list[Path],
    since: str | None = None,
    repo_filter: str | None = None,
    branch_filter: str | None = None,
    limit: int | None = None,
) -> list[SessionMeta]:
    """Discover sessions across one or more Copilot CLI home directories.

    Reads both `session-store.db` (if present) and `session-state/<id>/events.jsonl`
    so recently ended or unindexed sessions are still captured.
    """
    since_dt = parse_since(since)
    sessions_by_id: dict[str, SessionMeta] = {}

    for home in copilot_homes:
        try:
            if not home.exists():
                continue
        except OSError:
            continue

        db_path = home / "session-store.db"
        try:
            if db_path.is_file():
                for meta in _read_session_store_index(db_path, home):
                    sessions_by_id[meta.session_id] = meta
        except OSError:
            pass

        state_dir = home / "session-state"
        try:
            if state_dir.is_dir():
                for child in state_dir.iterdir():
                    if not child.is_dir():
                        continue
                    events_file = child / "events.jsonl"
                    if not events_file.is_file():
                        continue
                    sid = child.name
                    if sid in sessions_by_id:
                        if not sessions_by_id[sid].events_path:
                            sessions_by_id[sid].events_path = str(events_file)
                    else:
                        meta = _infer_meta_from_events_file(sid, home, events_file)
                        sessions_by_id[sid] = meta
        except OSError:
            continue

    filtered: list[SessionMeta] = []
    for meta in sessions_by_id.values():
        if since_dt is not None:
            ref_dt = _parse_timestamp(meta.updated_at) or _parse_timestamp(meta.created_at)
            if ref_dt is None and meta.events_path and Path(meta.events_path).is_file():
                ref_dt = datetime.fromtimestamp(
                    Path(meta.events_path).stat().st_mtime, tz=timezone.utc
                )
            if ref_dt is not None and ref_dt < since_dt:
                continue

        if repo_filter:
            haystack = f"{meta.repository} {meta.cwd}".lower()
            if repo_filter.lower() not in haystack:
                continue

        if branch_filter:
            if branch_filter.lower() not in meta.branch.lower():
                continue

        filtered.append(meta)

    filtered.sort(
        key=lambda m: (
            _parse_timestamp(m.updated_at)
            or _parse_timestamp(m.created_at)
            or datetime.min.replace(tzinfo=timezone.utc)
        ),
        reverse=True,
    )
    if limit is not None and limit > 0:
        return filtered[:limit]
    return filtered


def _read_session_store_index(db_path: Path, home: Path) -> list[SessionMeta]:
    results: list[SessionMeta] = []
    try:
        conn = _open_readonly_sqlite(db_path)
    except sqlite3.Error:
        return results

    try:
        tables = _existing_tables(conn)
        if "sessions" not in tables:
            return results

        cols = _table_columns(conn, "sessions")
        id_col = "id" if "id" in cols else ("session_id" if "session_id" in cols else "")
        if not id_col:
            return results

        # Precompute turn counts & touched files if tables exist
        turn_counts: dict[str, int] = {}
        if "turns" in tables:
            t_cols = _table_columns(conn, "turns")
            fk = "session_id" if "session_id" in t_cols else ""
            if fk:
                for row in conn.execute(f"SELECT {fk} AS sid, COUNT(*) AS cnt FROM turns GROUP BY {fk}"):
                    turn_counts[str(row["sid"])] = int(row["cnt"])

        files_map: dict[str, list[str]] = {}
        if "session_files" in tables:
            f_cols = _table_columns(conn, "session_files")
            fk = "session_id" if "session_id" in f_cols else ""
            path_col = next((c for c in ("file_path", "path", "filename") if c in f_cols), "")
            if fk and path_col:
                for row in conn.execute(f"SELECT {fk} AS sid, {path_col} AS fp FROM session_files"):
                    sid_val = str(row["sid"])
                    fp_val = str(row["fp"] or "")
                    if fp_val:
                        files_map.setdefault(sid_val, []).append(fp_val)

        for row in conn.execute("SELECT * FROM sessions"):
            sid = str(row[id_col] or "").strip()
            if not sid:
                continue
            events_file = home / "session-state" / sid / "events.jsonl"
            meta = SessionMeta(
                session_id=sid,
                source_home=str(home),
                summary=_first_present(row, cols, ("summary", "title", "description")),
                cwd=_first_present(row, cols, ("cwd", "working_directory", "workdir")),
                repository=_first_present(row, cols, ("repository", "repo", "git_repo")),
                branch=_first_present(row, cols, ("branch", "git_branch")),
                host_type=_first_present(row, cols, ("host_type", "platform", "host")),
                created_at=_first_present(row, cols, ("created_at", "created", "started_at", "timestamp")),
                updated_at=_first_present(row, cols, ("updated_at", "updated", "last_active_at", "ended_at")),
                events_path=str(events_file) if events_file.is_file() else "",
                turn_count=turn_counts.get(sid, 0),
                files_touched=files_map.get(sid, []),
            )
            results.append(meta)
    except sqlite3.Error:
        return results
    finally:
        conn.close()

    return results


def _infer_meta_from_events_file(session_id: str, home: Path, events_file: Path) -> SessionMeta:
    cwd = ""
    repo = ""
    branch = ""
    created_at = ""
    updated_at = ""
    mtime_dt: datetime | None = None
    try:
        mtime_dt = datetime.fromtimestamp(events_file.stat().st_mtime, tz=timezone.utc)
        mtime = mtime_dt.isoformat()
    except OSError:
        mtime = ""

    try:
        with events_file.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if idx > 50:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ts = str(obj.get("timestamp") or "")
                if ts and not created_at:
                    created_at = ts
                if ts:
                    updated_at = ts
                if obj.get("type") == "session.start":
                    data = obj.get("data") or {}
                    if isinstance(data, dict):
                        cwd = str(data.get("cwd") or data.get("workingDirectory") or cwd)
                        repo = str(data.get("repository") or data.get("repo") or repo)
                        branch = str(data.get("branch") or branch)

        # Read tail chunk so long sessions (>50 events) capture the actual latest event timestamp
        tail_ts = _read_last_event_timestamp(events_file)
        if tail_ts:
            updated_at = tail_ts
    except OSError:
        pass

    # Prefer file mtime when newer than parsed event timestamp
    parsed_upd = _parse_timestamp(updated_at)
    if mtime_dt is not None and (parsed_upd is None or mtime_dt > parsed_upd):
        updated_at = mtime

    return SessionMeta(
        session_id=session_id,
        source_home=str(home),
        cwd=cwd,
        repository=repo,
        branch=branch,
        created_at=created_at or mtime,
        updated_at=updated_at or mtime,
        events_path=str(events_file),
    )


def _read_last_event_timestamp(events_file: Path, tail_bytes: int = 16384) -> str:
    """Read the last valid JSON event timestamp from the tail of `events.jsonl` in O(1)."""
    try:
        size = events_file.stat().st_size
        if size <= 0:
            return ""
        with events_file.open("rb") as fh:
            if size > tail_bytes:
                fh.seek(size - tail_bytes)
            chunk = fh.read().decode("utf-8", errors="replace")
        for line in reversed(chunk.splitlines()):
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and obj.get("timestamp"):
                return str(obj["timestamp"])
    except OSError:
        return ""
    return ""


def load_session_data(meta: SessionMeta) -> SessionData:
    """Load events, turns, and checkpoints for a single session."""
    events: list[EventRecord] = []
    if meta.events_path and Path(meta.events_path).is_file():
        events = parse_events_jsonl(Path(meta.events_path))

    turns: list[TurnRecord] = []
    checkpoints: list[str] = []

    db_path = Path(meta.source_home) / "session-store.db"
    if db_path.is_file():
        db_turns, db_checkpoints = _load_db_turns_and_checkpoints(db_path, meta.session_id)
        turns.extend(db_turns)
        checkpoints.extend(db_checkpoints)

    if not turns and events:
        turns = _derive_turns_from_events(events)

    return SessionData(meta=meta, events=events, turns=turns, checkpoints=checkpoints)


def parse_events_jsonl(events_file: Path) -> list[EventRecord]:
    """Parse a Copilot CLI `events.jsonl` stream into structured EventRecord instances."""
    records: list[EventRecord] = []
    try:
        with events_file.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(payload, dict):
                    continue
                etype = str(payload.get("type") or payload.get("event") or "").strip()
                if not etype:
                    continue
                data = payload.get("data")
                if not isinstance(data, dict):
                    data = {"value": data} if data is not None else {}
                records.append(
                    EventRecord(
                        event_type=etype,
                        timestamp=str(payload.get("timestamp") or ""),
                        event_id=str(payload.get("id") or ""),
                        parent_id=str(payload.get("parentId") or ""),
                        data=data,
                    )
                )
    except OSError:
        return records
    return records


def _load_db_turns_and_checkpoints(
    db_path: Path, session_id: str
) -> tuple[list[TurnRecord], list[str]]:
    turns: list[TurnRecord] = []
    checkpoints: list[str] = []
    try:
        conn = _open_readonly_sqlite(db_path)
    except sqlite3.Error:
        return turns, checkpoints

    try:
        tables = _existing_tables(conn)
        if "turns" in tables:
            cols = _table_columns(conn, "turns")
            if "session_id" in cols:
                order_col = next((c for c in ("turn_index", "id", "created_at", "timestamp") if c in cols), "rowid")
                rows = conn.execute(
                    f"SELECT * FROM turns WHERE session_id = ? ORDER BY {order_col} ASC",
                    (session_id,),
                ).fetchall()
                for idx, row in enumerate(rows):
                    turns.append(
                        TurnRecord(
                            turn_index=idx,
                            user_message=_first_present(row, cols, ("user_message", "prompt", "input")),
                            assistant_response=_first_present(
                                row, cols, ("assistant_response", "response", "output")
                            ),
                            timestamp=_first_present(row, cols, ("created_at", "timestamp")),
                        )
                    )
        if "checkpoints" in tables:
            cols = _table_columns(conn, "checkpoints")
            if "session_id" in cols:
                text_col = next((c for c in ("overview", "summary", "title", "content") if c in cols), "")
                if text_col:
                    rows = conn.execute(
                        f"SELECT {text_col} AS txt FROM checkpoints WHERE session_id = ?",
                        (session_id,),
                    ).fetchall()
                    for row in rows:
                        if row["txt"]:
                            checkpoints.append(str(row["txt"]))
    except sqlite3.Error:
        pass
    finally:
        conn.close()

    return turns, checkpoints


def _derive_turns_from_events(events: list[EventRecord]) -> list[TurnRecord]:
    turns: list[TurnRecord] = []
    current_user: str | None = None
    current_ts = ""
    assistant_parts: list[str] = []

    for ev in events:
        if ev.event_type == "user.message":
            if current_user is not None:
                turns.append(
                    TurnRecord(
                        turn_index=len(turns),
                        user_message=current_user,
                        assistant_response="\n".join(assistant_parts).strip(),
                        timestamp=current_ts,
                    )
                )
            current_user = extract_text_field(ev.data, ("content", "message", "text", "prompt"))
            current_ts = ev.timestamp
            assistant_parts = []
        elif ev.event_type == "assistant.message":
            txt = extract_text_field(ev.data, ("content", "message", "text", "output"))
            if txt:
                assistant_parts.append(txt)

    if current_user is not None:
        turns.append(
            TurnRecord(
                turn_index=len(turns),
                user_message=current_user,
                assistant_response="\n".join(assistant_parts).strip(),
                timestamp=current_ts,
            )
        )
    return turns


def extract_text_field(data: dict[str, Any], keys: tuple[str, ...]) -> str:
    """Safely extract text from nested Copilot CLI event data dicts."""
    for key in keys:
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val
        if isinstance(val, dict):
            nested = extract_text_field(val, ("content", "text", "message", "stdout", "stderr"))
            if nested:
                return nested
    return ""


def find_session_by_id(
    session_id: str, copilot_homes: list[Path], cwd_hint: str = ""
) -> SessionMeta | None:
    """Locate a single session by ID (or newest matching cwd if ID omitted by hook)."""
    if session_id:
        for home in copilot_homes:
            ev_path = home / "session-state" / session_id / "events.jsonl"
            if ev_path.is_file():
                meta = _infer_meta_from_events_file(session_id, home, ev_path)
                db_path = home / "session-store.db"
                if db_path.is_file():
                    for db_meta in _read_session_store_index(db_path, home):
                        if db_meta.session_id == session_id:
                            if not db_meta.events_path:
                                db_meta.events_path = str(ev_path)
                            return db_meta
                return meta

    # Fallback: pick the most recently updated session (matching cwd_hint if provided)
    sessions = discover_sessions(copilot_homes, limit=25)
    if cwd_hint:
        norm_hint = str(Path(cwd_hint)).lower().rstrip("\\/")
        for meta in sessions:
            if meta.cwd and str(Path(meta.cwd)).lower().rstrip("\\/") == norm_hint:
                return meta
    return sessions[0] if sessions else None
