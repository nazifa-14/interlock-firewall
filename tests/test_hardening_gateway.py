"""Hardening tests for gateway.py (E2 409, E7 403, E8 413/422, E11 422, E13 startup)."""
from __future__ import annotations

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from gateway import create_app
from seed_sandbox import seed_sandbox

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture
def gw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    db_path = tmp_path / "ledger.db"

    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(db_path))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(sandbox))
    monkeypatch.setenv(
        "INTERLOCK_AGENT_TOKENS",
        json.dumps({"tok-a": "inbox_assistant", "tok-b": "other_agent"}),
    )
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))
    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "gw-secret-cred")

    app = create_app()
    with TestClient(app) as client:
        yield client, db_path


def test_e2_gateway_returns_409_on_idempotency_key_reuse_with_different_payload(gw) -> None:
    client, _ = gw
    r1 = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-409",
            "task": "t",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-same",
        },
        headers={"Authorization": "Bearer tok-a"},
    )
    assert r1.status_code == 200
    assert r1.json()["status"] == "executed"

    r2 = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-409",
            "task": "t",
            "tool": "read_email",
            "args": {"id": "e1"},
            "idempotency_key": "k-same",
        },
        headers={"Authorization": "Bearer tok-a"},
    )
    assert r2.status_code == 409
    assert "idempotency_key_reuse" in r2.json()["reason_codes"]


def test_e7_different_agent_on_existing_session_gets_403_and_writes_nothing(gw) -> None:
    client, _ = gw
    r1 = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-owned",
            "task": "t",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-own-1",
        },
        headers={"Authorization": "Bearer tok-a"},
    )
    assert r1.status_code == 200

    # Different agent token tries to use the same session_id
    r2 = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-owned",
            "task": "hijack",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-own-2",
        },
        headers={"Authorization": "Bearer tok-b"},
    )
    assert r2.status_code == 403

    # Verify nothing was written under s-owned by tok-b (attempting same k-own-2 as tok-a succeeds)
    r3 = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-owned",
            "task": "t",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-own-2",
        },
        headers={"Authorization": "Bearer tok-a"},
    )
    assert r3.status_code == 200
    assert r3.json()["status"] == "executed"


@pytest.mark.parametrize("bad_key", [None, "", "   ", 123, True])
def test_e11_missing_or_empty_idempotency_key_returns_422(gw, bad_key) -> None:
    client, _ = gw
    body = {
        "session_id": "s-e11",
        "task": "t",
        "tool": "read_file",
        "args": {"path": "/workspace/notes.txt"},
    }
    if bad_key is not None:
        body["idempotency_key"] = bad_key

    r = client.post(
        "/v1/tool-calls",
        json=body,
        headers={"Authorization": "Bearer tok-a"},
    )
    assert r.status_code == 422


def test_e8_request_body_over_2mb_returns_413(gw) -> None:
    client, _ = gw
    huge_payload = json.dumps(
        {
            "session_id": "s-big",
            "task": "t",
            "tool": "write_file",
            "args": {"path": "/workspace/drafts/huge.txt", "content": "x" * (2 * 1024 * 1024 + 100)},
            "idempotency_key": "k-big",
        }
    )
    r = client.post(
        "/v1/tool-calls",
        content=huge_payload.encode("utf-8"),
        headers={"Authorization": "Bearer tok-a", "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_e13_gateway_refuses_start_when_credential_missing_or_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(sandbox))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"tok-a": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))

    monkeypatch.delenv("INTERLOCK_TOOL_CREDENTIAL", raising=False)
    with pytest.raises(RuntimeError):
        create_app()

    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "   ")
    with pytest.raises(RuntimeError):
        create_app()


def test_e13_gateway_refuses_start_when_sandbox_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(tmp_path / "missing_sandbox"))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"tok-a": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))
    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "gw-secret-cred")

    with pytest.raises(RuntimeError):
        create_app()


def test_e13_gateway_refuses_start_when_db_path_not_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    not_a_dir = tmp_path / "file_blocking_dir"
    not_a_dir.write_text("i am a file", encoding="utf-8")

    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(not_a_dir / "ledger.db"))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(sandbox))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"tok-a": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))
    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "gw-secret-cred")

    with pytest.raises((RuntimeError, OSError)):
        create_app()
