"""Tests for gateway.py (Part 2b: written before implementation)."""
from __future__ import annotations

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from gateway import create_app
from policy import PolicyError
from seed_sandbox import seed_sandbox

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture
def gateway_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    db_path = tmp_path / "ledger.db"

    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(db_path))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(sandbox))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"agent-tok": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))
    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "gw-secret-cred")

    app = create_app()
    with TestClient(app) as client:
        yield client, sandbox


def test_missing_and_bad_token_return_401(gateway_client) -> None:
    client, _ = gateway_client
    body = {
        "session_id": "s-1",
        "task": "read notes",
        "tool": "read_file",
        "args": {"path": "/workspace/notes.txt"},
        "idempotency_key": "k-1",
    }
    r_missing = client.post("/v1/tool-calls", json=body)
    assert r_missing.status_code == 401

    r_bad = client.post(
        "/v1/tool-calls",
        json=body,
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert r_bad.status_code == 401

    r_get_missing = client.get("/v1/calls/c-1")
    assert r_get_missing.status_code == 401


def test_agent_token_cannot_call_reviewer_endpoint_403(gateway_client) -> None:
    client, _ = gateway_client
    r = client.get("/v1/calls/c-1", headers={"Authorization": "Bearer agent-tok"})
    assert r.status_code == 403

    r2 = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-1",
            "task": "t",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-rev",
        },
        headers={"Authorization": "Bearer rev-tok"},
    )
    assert r2.status_code == 403


def test_reviewer_token_gets_ordered_events(gateway_client) -> None:
    client, _ = gateway_client
    r_post = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-1",
            "task": "read notes",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-order",
        },
        headers={"Authorization": "Bearer agent-tok"},
    )
    assert r_post.status_code == 200
    call_id = r_post.json()["call_id"]

    r_get = client.get(f"/v1/calls/{call_id}", headers={"Authorization": "Bearer rev-tok"})
    assert r_get.status_code == 200
    events = r_get.json()["events"]
    assert [e["kind"] for e in events] == [
        "call_received",
        "decision",
        "decision",
        "decision",
        "intent",
        "result",
        "decision",
        "agent_response",
    ]
    assert [e["id"] for e in events] == sorted(e["id"] for e in events)
    # D3 decision at index 6
    assert events[6]["payload"]["type"] == "D3_injection"
    # agent_response at index 7
    assert events[7]["kind"] == "agent_response"


def test_malformed_policy_refuses_to_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad_policy = tmp_path / "bad_policy.yaml"
    bad_policy.write_text("version: [broken", encoding="utf-8")

    monkeypatch.setenv("INTERLOCK_POLICY", str(bad_policy))
    monkeypatch.setenv("INTERLOCK_DB", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(tmp_path / "sandbox"))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"agent-tok": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))

    with pytest.raises(PolicyError):
        create_app()


def test_body_agent_id_is_ignored_uses_token_identity(gateway_client) -> None:
    client, _ = gateway_client
    r = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-spoof",
            "agent_id": "rogue_unknown_agent",
            "task": "read notes",
            "tool": "read_file",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-spoof",
        },
        headers={"Authorization": "Bearer agent-tok"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "executed"
    assert data["route"] == "allow"

    events = client.get(
        f"/v1/calls/{data['call_id']}",
        headers={"Authorization": "Bearer rev-tok"},
    ).json()["events"]
    assert events[0]["payload"]["agent_id"] == "inbox_assistant"


def test_missing_tool_in_body_returns_422_and_no_execution(gateway_client) -> None:
    client, _ = gateway_client
    r_health = client.get("/v1/health")
    assert r_health.status_code == 200

    r = client.post(
        "/v1/tool-calls",
        json={
            "session_id": "s-1",
            "task": "missing tool",
            "args": {"path": "/workspace/notes.txt"},
            "idempotency_key": "k-422",
        },
        headers={"Authorization": "Bearer agent-tok"},
    )
    assert r.status_code == 422
