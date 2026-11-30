"""Tests for client.py (Part 2b: written before implementation)."""
from __future__ import annotations

import json
from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

from client import InterlockClient, InterlockUnavailable
from gateway import create_app
from seed_sandbox import seed_sandbox

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


def _make_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(sandbox))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"agent-tok": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))
    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "gw-secret-cred")
    return create_app(), sandbox


def test_client_round_trip_in_process_executes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app, _ = _make_app(tmp_path, monkeypatch)
    with TestClient(app) as tc:
        def handler(req: httpx.Request) -> httpx.Response:
            r = tc.request(
                method=req.method,
                url=req.url.path,
                headers=dict(req.headers),
                content=req.content,
            )
            return httpx.Response(
                status_code=r.status_code,
                headers=list(r.headers.items()),
                content=r.content,
            )

        client = InterlockClient(
            base_url="http://interlock.local",
            token="agent-tok",
            session_id="s-client-1",
            task="read workspace notes",
            transport=httpx.MockTransport(handler),
        )
        resp = client.call("read_file", {"path": "/workspace/notes.txt"})
        assert resp["status"] == "executed"
        assert resp["route"] == "allow"
        assert "Team sync notes" in resp["result"]["content"]

        @client.tool("read_email")
        def read_email(id: str, folder: str = "inbox"):
            raise AssertionError("stub body must never run locally")

        email_resp = read_email("e1")
        assert email_resp["status"] == "executed"
        assert email_resp["result"]["id"] == "e1"
        client.close()


def test_gateway_unreachable_raises_interlock_unavailable_and_reuses_idempotency_key(
    tmp_path: Path,
) -> None:
    seen_keys: list[str] = []

    def failing_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_keys.append(body["idempotency_key"])
        raise httpx.ConnectError("connection refused", request=request)

    transport = httpx.MockTransport(failing_handler)
    client = InterlockClient(
        base_url="http://127.0.0.1:59999",
        token="agent-tok",
        session_id="s-down",
        task="write draft",
        transport=transport,
    )

    with pytest.raises(InterlockUnavailable):
        client.call("write_file", {"path": "/workspace/drafts/a.txt", "content": "hi"})

    # Same auto-generated idempotency key reused across retry attempts
    assert len(seen_keys) >= 1
    assert len(set(seen_keys)) == 1
    assert not (tmp_path / "workspace" / "drafts" / "a.txt").exists()
    client.close()
