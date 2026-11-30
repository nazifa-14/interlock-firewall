"""Hardening tests for pipeline.py and ledger.py (E1, E2, E3, E4)."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
import yaml

from ledger import Ledger
from pipeline import process_call
from policy import load_policy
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
    session_id: str = "s-hard",
    agent_id: str = "inbox_assistant",
) -> ToolCall:
    return ToolCall(
        call_id=call_id,
        session_id=session_id,
        agent_id=agent_id,
        tool=tool,
        args=args,
        task="hardening test",
    )


def test_e1_concurrent_same_key_runs_tool_once(env) -> None:
    policy, ledger, _, _ = env
    run_count = 0
    count_lock = threading.Lock()
    entered = threading.Event()
    release = threading.Event()

    class SlowCountingTools:
        def is_side_effecting(self, tool_name: str) -> bool:
            return False

        def execute(self, tool: str, args: dict) -> dict:
            nonlocal run_count
            with count_lock:
                run_count += 1
            entered.set()
            release.wait(timeout=2.0)
            return {"path": args["path"], "content": "ok"}

    tools = SlowCountingTools()

    def worker(cid: str) -> dict:
        return process_call(
            _call("read_file", {"path": "/workspace/notes.txt"}, call_id=cid),
            policy,
            ledger,
            tools,
            timeout_s=5.0,
            idempotency_key="k-race",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(worker, "c-race-1")
        assert entered.wait(timeout=2.0)
        f2 = pool.submit(worker, "c-race-2")
        r2 = f2.result(timeout=2.0)
        release.set()
        r1 = f1.result(timeout=2.0)

    assert run_count == 1
    assert r1["status"] == "executed"
    assert r2["status"] in ("in_progress", "executed")
    call_received_events = [
        e for e in ledger.find_by_idempotency("s-hard", "k-race") if e["kind"] == "call_received"
    ]
    assert len(call_received_events) == 1


def test_e2_idempotency_key_reuse_with_different_args_rejected_and_preserves_result(env) -> None:
    policy, ledger, tools, _ = env
    r1 = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-e2-1"),
        policy,
        ledger,
        tools,
        idempotency_key="k-e2",
    )
    assert r1["status"] == "executed"

    r2 = process_call(
        _call("read_email", {"id": "e1"}, call_id="c-e2-2"),
        policy,
        ledger,
        tools,
        idempotency_key="k-e2",
    )
    assert r2["status"] == "conflict"
    assert "idempotency_key_reuse" in r2["reason_codes"]

    # Recorded result must remain intact
    r3 = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-e2-3"),
        policy,
        ledger,
        tools,
        idempotency_key="k-e2",
    )
    assert r3["status"] == "executed"
    assert r3["result"] == r1["result"]


def test_e3_intent_append_failure_prevents_tool_execution(env, monkeypatch: pytest.MonkeyPatch) -> None:
    policy, ledger, _, _ = env
    called = False

    class GuardedTools:
        def execute(self, tool: str, args: dict) -> dict:
            nonlocal called
            called = True
            return {"ok": True}

    orig_append = ledger.append

    def failing_append(kind: str, *args, **kwargs):
        if kind == "intent":
            raise OSError("disk full before intent")
        return orig_append(kind, *args, **kwargs)

    monkeypatch.setattr(ledger, "append", failing_append)

    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-e3"),
        policy,
        ledger,
        GuardedTools(),
        idempotency_key="k-e3",
    )
    assert resp["status"] == "error"
    assert called is False


def test_e4_side_effecting_timeout_is_indeterminate_even_if_it_completes_later(
    env, tmp_path: Path
) -> None:
    _, ledger, _, _ = env
    raw = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw["thresholds"]["risk"]["auto_max"] = 60
    raw["thresholds"]["risk"]["approval_max"] = 90
    raw["thresholds"]["irreversible_risk_auto_max"] = 50
    relaxed_path = tmp_path / "relaxed.yaml"
    relaxed_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    relaxed_policy = load_policy(relaxed_path)

    finished_late = threading.Event()
    calls = 0

    class LateSlowWriteTool:
        def is_side_effecting(self, tool_name: str) -> bool:
            return True

        def execute(self, tool: str, args: dict) -> dict:
            nonlocal calls
            calls += 1
            time.sleep(0.15)
            finished_late.set()
            return {"path": args["path"], "snapshot_id": "did_not_exist"}

    resp = process_call(
        _call(
            "write_file",
            {"path": "/workspace/drafts/late.txt", "content": "hello"},
            call_id="c-e4",
        ),
        relaxed_policy,
        ledger,
        LateSlowWriteTool(),
        timeout_s=0.03,
        idempotency_key="k-e4",
    )
    assert resp["status"] == "indeterminate"

    # Wait until the slow background call actually completes
    assert finished_late.wait(timeout=2.0)

    events = ledger.events_for_call("c-e4")
    assert any(e["kind"] == "needs_reconciliation" for e in events)
    assert not any(e["kind"] == "result" for e in events)

    # Retry with the same key must remain indeterminate and not run again
    retry_resp = process_call(
        _call(
            "write_file",
            {"path": "/workspace/drafts/late.txt", "content": "hello"},
            call_id="c-e4-retry",
        ),
        relaxed_policy,
        ledger,
        LateSlowWriteTool(),
        timeout_s=0.03,
        idempotency_key="k-e4",
    )
    assert retry_resp["status"] == "indeterminate"
    assert calls == 1


def test_e4_read_tool_timeout_returns_error(env) -> None:
    policy, ledger, _, _ = env

    class SlowReadTool:
        def is_side_effecting(self, tool_name: str) -> bool:
            return False

        def execute(self, tool: str, args: dict) -> dict:
            time.sleep(0.2)
            return {"path": args["path"], "content": "late"}

    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-e4-read"),
        policy,
        ledger,
        SlowReadTool(),
        timeout_s=0.03,
        idempotency_key="k-e4-read",
    )
    assert resp["status"] == "error"
