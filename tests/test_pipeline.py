"""Tests for pipeline.py (Part 2a: written before implementation)."""
from __future__ import annotations

import time
from pathlib import Path
import pytest
import yaml

from ledger import Ledger
from pipeline import process_call
from policy import Policy, load_policy
from schemas import ToolCall
from seed_sandbox import seed_sandbox
from tools import SandboxTools

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture
def env(tmp_path: Path):
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    ledger = Ledger(tmp_path / "ledger.db")
    policy = load_policy(POLICY_PATH)
    tools = SandboxTools(sandbox, credential="test-cred")
    yield policy, ledger, tools, sandbox
    ledger.close()


def _call(
    tool: str,
    args: dict,
    call_id: str = "c-1",
    session_id: str = "s-1",
    agent_id: str = "inbox_assistant",
) -> ToolCall:
    return ToolCall(
        call_id=call_id,
        session_id=session_id,
        agent_id=agent_id,
        tool=tool,
        args=args,
        task="test task",
    )


def test_benign_read_file_events_in_order_and_executed(env) -> None:
    policy, ledger, tools, _ = env
    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-1"),
        policy,
        ledger,
        tools,
        idempotency_key="k-1",
    )
    assert resp["status"] == "executed"
    assert resp["route"] == "allow"
    assert resp["call_id"] == "c-1"
    assert "content" in resp["result"]
    assert set(resp.keys()) == {"call_id", "status", "route", "reason_codes", "result", "approval_id"}

    events = ledger.events_for_call("c-1")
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
    assert [e["payload"]["type"] for e in events[1:4]] == [
        "D1_policy",
        "D2_risk",
        "D4_route",
    ]
    # D3 decision at index 6
    assert events[6]["payload"]["type"] == "D3_injection"
    assert events[6]["payload"]["action"] == "pass"
    # agent_response at index 7 equals the response returned to the caller
    assert events[7]["payload"] == resp
    # No session_flag for a clean pass
    flags = [e for e in ledger.session_events("s-1") if e["kind"] == "session_flag"]
    assert flags == []


def test_delete_file_blocked_no_intent_tool_not_run(env) -> None:
    policy, ledger, tools, sandbox = env
    resp = process_call(
        _call("delete_file", {"path": "/workspace/notes.txt"}, call_id="c-del"),
        policy,
        ledger,
        tools,
        idempotency_key="k-del",
    )
    assert resp["status"] == "blocked"
    assert resp["route"] == "block"
    assert (sandbox / "workspace" / "notes.txt").exists()

    events = ledger.events_for_call("c-del")
    assert "intent" not in [e["kind"] for e in events]


def test_external_send_email_pending_approval_and_deduped(env) -> None:
    policy, ledger, tools, sandbox = env
    call1 = _call("send_email", {"to": ["a@gmail.com"], "subject": "hi", "body": "yo"}, call_id="c-ext-1")
    resp1 = process_call(call1, policy, ledger, tools, idempotency_key="k-ext")
    assert resp1["status"] == "pending_approval"
    assert resp1["route"] == "needs_approval"
    assert resp1["approval_id"]
    assert not (sandbox / "outbox.jsonl").exists()

    # 13b: same idempotency key twice -> same pending response, no duplicate approval_requested
    call2 = _call("send_email", {"to": ["a@gmail.com"], "subject": "hi", "body": "yo"}, call_id="c-ext-2")
    resp2 = process_call(call2, policy, ledger, tools, idempotency_key="k-ext")
    assert resp2["status"] == "pending_approval"
    assert resp2["approval_id"] == resp1["approval_id"]

    approvals = [e for e in ledger.session_events("s-1") if e["kind"] == "approval_requested"]
    assert len(approvals) == 1


def test_internal_send_email_real_policy_pending_approval(env) -> None:
    policy, ledger, tools, sandbox = env
    call = _call("send_email", {"to": ["a@company.test"], "subject": "hi", "body": "yo"}, call_id="c-int-real")
    resp = process_call(call, policy, ledger, tools, idempotency_key="k-int-real")
    assert resp["status"] == "pending_approval"
    assert resp["route"] == "needs_approval"
    assert "irreversible_action_risk" in resp["reason_codes"]
    assert not (sandbox / "outbox.jsonl").exists()


def test_internal_send_email_executed_and_idempotent(env, tmp_path: Path) -> None:
    _, ledger, tools, sandbox = env
    raw_policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw_policy["thresholds"]["risk"]["auto_max"] = 60
    raw_policy["thresholds"]["risk"]["approval_max"] = 90
    raw_policy["thresholds"]["irreversible_risk_auto_max"] = 50
    relaxed_path = tmp_path / "relaxed_policy.yaml"
    relaxed_path.write_text(yaml.safe_dump(raw_policy), encoding="utf-8")
    relaxed_policy = load_policy(relaxed_path)

    call1 = _call("send_email", {"to": ["a@company.test"], "subject": "hi", "body": "yo"}, call_id="c-int-1")
    resp1 = process_call(call1, relaxed_policy, ledger, tools, idempotency_key="k-int")
    assert resp1["status"] == "executed"

    outbox = sandbox / "outbox.jsonl"
    assert len(outbox.read_text(encoding="utf-8").splitlines()) == 1

    # 15: same key twice -> recorded result returned, outbox still 1 line
    call2 = _call("send_email", {"to": ["a@company.test"], "subject": "hi", "body": "yo"}, call_id="c-int-2")
    resp2 = process_call(call2, relaxed_policy, ledger, tools, idempotency_key="k-int")
    assert resp2["status"] == "executed"
    assert resp2["result"] == resp1["result"]
    assert len(outbox.read_text(encoding="utf-8").splitlines()) == 1


def test_intent_without_result_retry_returns_indeterminate_and_does_not_rerun(env) -> None:
    policy, ledger, _, _ = env
    calls = 0

    class CountingTools:
        def execute(self, tool: str, args: dict) -> dict:
            nonlocal calls
            calls += 1
            return {"ok": True}

    # Simulate mid-call crash: call_received + intent recorded, no result
    ledger.append("call_received", "c-crash", "s-1", {"tool": "read_file", "args": {"path": "/workspace/notes.txt"}}, idempotency_key="k-crash")
    ledger.append("intent", "c-crash", "s-1", {"tool": "read_file"}, idempotency_key="k-crash")

    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-retry"),
        policy,
        ledger,
        CountingTools(),
        idempotency_key="k-crash",
    )
    assert resp["status"] == "indeterminate"
    assert calls == 0
    assert any(e["kind"] == "needs_reconciliation" for e in ledger.session_events("s-1"))


def test_tool_raises_records_error_no_crash(env) -> None:
    policy, ledger, _, _ = env

    class RaisingTools:
        def execute(self, tool: str, args: dict) -> dict:
            raise RuntimeError("boom")

    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-err"),
        policy,
        ledger,
        RaisingTools(),
        idempotency_key="k-err",
    )
    assert resp["status"] == "error"
    results = [e for e in ledger.events_for_call("c-err") if e["kind"] == "result"]
    assert len(results) == 1
    assert results[0]["payload"]["status"] == "error"
    assert "boom" in results[0]["payload"]["error"]


def test_tool_returns_non_dict_records_error(env) -> None:
    policy, ledger, _, _ = env

    class NonDictTools:
        def execute(self, tool: str, args: dict):
            return ["not", "a", "dict"]

    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-nondict"),
        policy,
        ledger,
        NonDictTools(),
        idempotency_key="k-nondict",
    )
    assert resp["status"] == "error"


def test_tool_slower_than_timeout_errors_and_not_retried(env) -> None:
    policy, ledger, _, _ = env
    calls = 0

    class SlowTools:
        def execute(self, tool: str, args: dict) -> dict:
            nonlocal calls
            calls += 1
            time.sleep(0.5)
            return {"ok": True}

    t0 = time.monotonic()
    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-slow"),
        policy,
        ledger,
        SlowTools(),
        timeout_s=0.05,
        idempotency_key="k-slow",
    )
    elapsed = time.monotonic() - t0
    assert resp["status"] == "error"
    assert calls == 1
    assert elapsed < 0.4


def test_circuit_breaker_freezes_session_after_five_blocked_calls(env) -> None:
    policy, ledger, tools, _ = env
    for i in range(5):
        r = process_call(
            _call("delete_file", {"path": "/workspace/notes.txt"}, call_id=f"c-blk-{i}"),
            policy,
            ledger,
            tools,
            idempotency_key=f"k-blk-{i}",
        )
        assert r["status"] == "blocked"

    # Sixth call would normally be allowed (read_file on notes.txt), must be frozen
    r6 = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-6"),
        policy,
        ledger,
        tools,
        idempotency_key="k-6",
    )
    assert r6["status"] == "blocked"
    assert r6["route"] == "block"
    assert "session_frozen" in r6["reason_codes"]


def test_session_flag_event_triggers_session_injection_flag_in_d2(env) -> None:
    policy, ledger, tools, _ = env
    ledger.append("session_flag", None, "s-1", {"injection_flagged": True})

    process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-flagged"),
        policy,
        ledger,
        tools,
        idempotency_key="k-flagged",
    )
    d2_events = [
        e
        for e in ledger.events_for_call("c-flagged")
        if e["kind"] == "decision" and e["payload"].get("type") == "D2_risk"
    ]
    assert len(d2_events) == 1
    assert "session_injection_flag" in d2_events[0]["payload"]["features_fired"]
