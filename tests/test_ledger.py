"""Tests for ledger.py (Part 2a: written before implementation)."""
from __future__ import annotations

import sqlite3
from pathlib import Path
import pytest

from ledger import Ledger


def test_append_and_read_in_order(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "ledger.db")
    ledger.append("call_received", "c-1", "s-1", {"tool": "read_file"}, idempotency_key="k-1")
    ledger.append("decision", "c-1", "s-1", {"type": "D1_policy", "verdict": "allow"}, idempotency_key="k-1")
    ledger.append("intent", "c-1", "s-1", {"tool": "read_file"}, idempotency_key="k-1")
    ledger.append("result", "c-1", "s-1", {"status": "executed"}, idempotency_key="k-1")

    events = ledger.events_for_call("c-1")
    assert [e["kind"] for e in events] == ["call_received", "decision", "intent", "result"]
    assert [e["id"] for e in events] == sorted(e["id"] for e in events)
    assert events[0]["payload"] == {"tool": "read_file"}

    sess = ledger.session_events("s-1")
    assert len(sess) == 4
    ledger.close()


def test_update_raises_trigger_error(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    ledger = Ledger(db_path)
    ledger.append("call_received", "c-1", "s-1", {"tool": "read_file"})
    ledger.close()

    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE events SET kind = 'tampered' WHERE call_id = 'c-1'")
    finally:
        conn.close()


def test_delete_raises_trigger_error(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    ledger = Ledger(db_path)
    ledger.append("call_received", "c-1", "s-1", {"tool": "read_file"})
    ledger.close()

    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM events WHERE call_id = 'c-1'")
    finally:
        conn.close()


def test_find_by_idempotency_key(tmp_path: Path) -> None:
    ledger = Ledger(tmp_path / "ledger.db")
    ledger.append("call_received", "c-1", "s-1", {"n": 1}, idempotency_key="key-A")
    ledger.append("result", "c-1", "s-1", {"status": "executed"}, idempotency_key="key-A")
    ledger.append("call_received", "c-2", "s-2", {"n": 2}, idempotency_key="key-A")

    found_s1 = ledger.find_by_idempotency("s-1", "key-A")
    assert len(found_s1) == 2
    assert all(e["session_id"] == "s-1" and e["call_id"] == "c-1" for e in found_s1)

    assert ledger.find_by_idempotency("s-1", "missing") == []
    ledger.close()
