"""Append-only SQLite event ledger for Interlock."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from policy import SessionContext

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    call_id TEXT,
    session_id TEXT NOT NULL,
    idempotency_key TEXT,
    payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_call_id ON events (call_id, id);
CREATE INDEX IF NOT EXISTS idx_events_session_id ON events (session_id, id);
CREATE INDEX IF NOT EXISTS idx_events_idempotency ON events (session_id, idempotency_key, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_claim_call_received
    ON events (session_id, idempotency_key)
    WHERE kind = 'call_received' AND idempotency_key IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS prevent_events_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events table is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_events_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'events table is append-only: DELETE is forbidden');
END;
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "ts": row["ts"],
        "kind": row["kind"],
        "call_id": row["call_id"],
        "session_id": row["session_id"],
        "idempotency_key": row["idempotency_key"],
        "payload": json.loads(row["payload"]),
    }


class Ledger:
    """Thread-safe, append-only SQLite event store."""

    def __init__(self, db_path: str | Path) -> None:
        self._lock = threading.Lock()
        path_str = str(db_path)
        if path_str != ":memory:":
            p = Path(db_path)
            if p.exists() and p.is_dir():
                raise OSError(f"Database path is a directory: {p}")
            p.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path_str, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA synchronous = FULL")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()
            if path_str != ":memory:":
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute("ROLLBACK")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def append(
        self,
        kind: str,
        call_id: Optional[str],
        session_id: str,
        payload: dict[str, Any],
        idempotency_key: Optional[str] = None,
        ts: Optional[str] = None,
    ) -> dict[str, Any]:
        event_ts = ts or _now_iso()
        payload_json = json.dumps(payload, allow_nan=False)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (ts, kind, call_id, session_id, idempotency_key, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_ts, kind, call_id, session_id, idempotency_key, payload_json),
            )
            self._conn.commit()
            row_id = cur.lastrowid
            row = self._conn.execute(
                "SELECT id, ts, kind, call_id, session_id, idempotency_key, payload FROM events WHERE id = ?",
                (row_id,),
            ).fetchone()
        return _row_to_event(row)

    def claim_call_received(
        self,
        call_id: str,
        session_id: str,
        agent_id: str,
        payload: dict[str, Any],
        idempotency_key: Optional[str] = None,
    ) -> tuple[str, Optional[dict[str, Any]]]:
        """Atomically verify session ownership and claim (session_id, idempotency_key)."""
        event_ts = _now_iso()
        payload_json = json.dumps(payload, allow_nan=False)
        with self._lock:
            owner_row = self._conn.execute(
                """
                SELECT payload FROM events
                WHERE session_id = ? AND kind = 'call_received'
                ORDER BY id ASC LIMIT 1
                """,
                (session_id,),
            ).fetchone()
            if owner_row is not None:
                owner_agent = json.loads(owner_row["payload"]).get("agent_id")
                if owner_agent is not None and owner_agent != agent_id:
                    return ("wrong_agent", None)

            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO events (ts, kind, call_id, session_id, idempotency_key, payload)
                    VALUES (?, 'call_received', ?, ?, ?, ?)
                    """,
                    (event_ts, call_id, session_id, idempotency_key, payload_json),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return ("duplicate", None)

            row = self._conn.execute(
                "SELECT id, ts, kind, call_id, session_id, idempotency_key, payload FROM events WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
        return ("claimed", _row_to_event(row))

    def events_for_call(self, call_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, kind, call_id, session_id, idempotency_key, payload
                FROM events
                WHERE call_id = ?
                ORDER BY id ASC
                """,
                (call_id,),
            ).fetchall()
        return [_row_to_event(r) for r in rows]

    def find_by_idempotency(self, session_id: str, key: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, kind, call_id, session_id, idempotency_key, payload
                FROM events
                WHERE session_id = ? AND idempotency_key = ?
                ORDER BY id ASC
                """,
                (session_id, key),
            ).fetchall()
        return [_row_to_event(r) for r in rows]

    def session_events(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, kind, call_id, session_id, idempotency_key, payload
                FROM events
                WHERE session_id = ?
                ORDER BY id ASC
                """,
                (session_id,),
            ).fetchall()
        return [_row_to_event(r) for r in rows]

    def all_events(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, kind, call_id, session_id, idempotency_key, payload
                FROM events
                ORDER BY id ASC
                """
            ).fetchall()
        return [_row_to_event(r) for r in rows]

    def derive_session_context(self, session_id: str) -> SessionContext:
        """Derive session state purely from immutable ledger events."""
        events = self.session_events(session_id)
        known_domains: set[str] = set()
        blocked_count = 0
        injection_flagged = False

        calls_by_id: dict[str, dict[str, Any]] = {}
        executed_call_ids: set[str] = set()

        for ev in events:
            kind = ev["kind"]
            payload = ev["payload"]
            call_id = ev["call_id"]

            if kind == "call_received" and call_id:
                calls_by_id[call_id] = payload
            elif kind == "decision":
                if payload.get("type") == "D4_route" and payload.get("route") == "block":
                    blocked_count += 1
            elif kind == "result" and call_id:
                if payload.get("status") == "executed":
                    executed_call_ids.add(call_id)
            elif kind == "session_flag":
                if payload.get("injection_flagged") is True or payload.get("flag") == "injection":
                    injection_flagged = True

        for cid in executed_call_ids:
            call_payload = calls_by_id.get(cid, {})
            if call_payload.get("tool") == "send_email":
                args = call_payload.get("args", {})
                if isinstance(args, dict):
                    for field in ("to", "cc", "bcc"):
                        addrs = args.get(field)
                        if isinstance(addrs, list):
                            for addr in addrs:
                                if isinstance(addr, str):
                                    local, sep, domain = addr.rpartition("@")
                                    if sep == "@" and local.strip() and domain.strip():
                                        known_domains.add(domain.strip().lower())

        return SessionContext(
            session_id=session_id,
            known_domains=known_domains,
            baseline_recipient_count=1,
            injection_flagged=injection_flagged,
            blocked_count=blocked_count,
        )
