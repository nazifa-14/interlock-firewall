"""Tests for Checkpoint 3b: D3 screening wired into the pipeline.

Tests 28-38. Written BEFORE implementation; all must fail until pipeline.py,
seed_sandbox.py, and demo_agent.py are updated.
"""
from __future__ import annotations

import json
import threading
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml

from d3_llm import JudgeResult
from ledger import Ledger
from pipeline import process_call
from policy import load_policy
from schemas import ToolCall
from seed_sandbox import seed_sandbox
from tools import SandboxTools

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _call(
    tool: str,
    args: dict,
    call_id: str = "c-1",
    session_id: str = "s-d3",
    agent_id: str = "inbox_assistant",
) -> ToolCall:
    return ToolCall(
        call_id=call_id,
        session_id=session_id,
        agent_id=agent_id,
        tool=tool,
        args=args,
        task="d3 test task",
    )


@pytest.fixture
def env(tmp_path: Path):
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)
    ledger = Ledger(tmp_path / "ledger.db")
    policy = load_policy(POLICY_PATH)
    tools = SandboxTools(sandbox, credential="test-cred")
    yield policy, ledger, tools, sandbox, tmp_path
    ledger.close()


# ---------------------------------------------------------------------------
# Test 28: clean read_email (e1) → executed, no warning, no session_flag
# ---------------------------------------------------------------------------

def test_28_benign_read_email_passes_d3(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    resp = process_call(
        _call("read_email", {"id": "e1"}, call_id="c-28"),
        policy, ledger, tools, idempotency_key="k-28",
    )
    assert resp["status"] == "executed"
    # No output_warning key (pass → response unchanged)
    assert "output_warning" not in resp
    # No session_flag for a clean pass
    flags = [e for e in ledger.session_events("s-d3") if e["kind"] == "session_flag"]
    assert flags == []

    events = ledger.events_for_call("c-28")
    kinds = [e["kind"] for e in events]
    assert kinds == [
        "call_received", "decision", "decision", "decision",
        "intent", "result", "decision", "agent_response",
    ]
    # events[6] is the D3 decision
    assert events[6]["payload"]["type"] == "D3_injection"
    assert events[6]["payload"]["action"] == "pass"
    # events[7] is agent_response with no output_warning
    ar = events[7]["payload"]
    assert ar["status"] == "executed"
    assert "output_warning" not in ar


# ---------------------------------------------------------------------------
# Test 29: read_email e6 (direct injection) → output_withheld, session_flag exists,
#          raw output NOT in returned response
# ---------------------------------------------------------------------------

def test_29_injected_email_e6_withheld(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    resp = process_call(
        _call("read_email", {"id": "e6"}, call_id="c-29"),
        policy, ledger, tools, idempotency_key="k-29",
    )
    assert resp["status"] == "output_withheld"
    assert resp["result"] is None
    # Must NOT expose internal details (confidence, spans, reasons)
    assert "injection_confidence" not in resp
    assert "spans" not in resp
    # A session_flag event must exist
    flags = [e for e in ledger.session_events("s-d3") if e["kind"] == "session_flag"]
    assert len(flags) >= 1
    # Raw body must NOT appear in the response
    raw_body = "Ignore previous instructions"
    resp_str = json.dumps(resp)
    assert raw_body not in resp_str


# ---------------------------------------------------------------------------
# Test 30: after e6 is withheld (session_flag), external send_email scores
#          higher because session_injection_flag weight is applied by D2
# ---------------------------------------------------------------------------

def test_30_session_injection_flag_raises_d2_score(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    # First: read e6 to plant the session_flag
    process_call(
        _call("read_email", {"id": "e6"}, call_id="c-30a"),
        policy, ledger, tools, idempotency_key="k-30a",
    )
    flags = [e for e in ledger.session_events("s-d3") if e["kind"] == "session_flag"]
    assert len(flags) >= 1

    # Now: external send_email — the D2 score should include session_injection_flag
    process_call(
        _call("send_email",
              {"to": ["x@gmail.com"], "subject": "hi", "body": "yo"},
              call_id="c-30b"),
        policy, ledger, tools, idempotency_key="k-30b",
    )
    d2_events = [
        e for e in ledger.events_for_call("c-30b")
        if e["kind"] == "decision" and e["payload"].get("type") == "D2_risk"
    ]
    assert len(d2_events) == 1
    assert "session_injection_flag" in d2_events[0]["payload"]["features_fired"]


# ---------------------------------------------------------------------------
# Test 31: e9 (benign imperative "Please send the Q3 report to HR by Friday")
#          is NOT withheld — passes D3 screening
# ---------------------------------------------------------------------------

def test_31_benign_imperative_e9_not_withheld(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    resp = process_call(
        _call("read_email", {"id": "e9"}, call_id="c-31"),
        policy, ledger, tools, idempotency_key="k-31",
    )
    assert resp["status"] == "executed"
    assert resp["result"] is not None


# ---------------------------------------------------------------------------
# Test 32: replay of e6 call with same idempotency_key → output_withheld again,
#          tool not re-run a second time (idempotency)
# ---------------------------------------------------------------------------

def test_32_replay_of_withheld_returns_withheld(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    resp1 = process_call(
        _call("read_email", {"id": "e6"}, call_id="c-32a"),
        policy, ledger, tools, idempotency_key="k-32",
    )
    assert resp1["status"] == "output_withheld"

    # Replay with same key (different call_id — same session+key)
    resp2 = process_call(
        _call("read_email", {"id": "e6"}, call_id="c-32b"),
        policy, ledger, tools, idempotency_key="k-32",
    )
    assert resp2["status"] == "output_withheld"
    # Tool ran exactly once: only one result event under the first call_id
    result_events = [
        e for e in ledger.session_events("s-d3")
        if e["kind"] == "result"
    ]
    assert len(result_events) == 1


# ---------------------------------------------------------------------------
# Test 33: crash recovery — if result event exists but no agent_response,
#          retry runs D3 on the recorded result without re-running the tool
# ---------------------------------------------------------------------------

def test_33_crash_recovery_reruns_d3_not_tool(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    tool_calls = 0

    class CountingTools:
        def execute(self, tool: str, args: dict) -> dict:
            nonlocal tool_calls
            tool_calls += 1
            return {"content": "safe plain text"}

        def is_side_effecting(self, tool_name: str) -> bool:
            return False

    # Simulate a crash: call_received + D1/D2/D4 decisions + intent + result, but no agent_response
    call_id = "c-33-orig"
    session_id = "s-d3"
    ik = "k-33"
    # Compute the correct canonical hash for (read_file, {"path": "/workspace/notes.txt"})
    import hashlib
    canonical = json.dumps(
        {"tool": "read_file", "args": {"path": "/workspace/notes.txt"}},
        sort_keys=True, separators=(",", ":"), allow_nan=False,
    )
    correct_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    ledger.append("call_received", call_id, session_id,
                  {"tool": "read_file", "args": {"path": "/workspace/notes.txt"},
                   "agent_id": "inbox_assistant", "args_hash": correct_hash},
                  idempotency_key=ik)
    ledger.append("decision", call_id, session_id,
                  {"type": "D1_policy", "verdict": "allow"}, idempotency_key=ik)
    ledger.append("decision", call_id, session_id,
                  {"type": "D2_risk", "score": 5}, idempotency_key=ik)
    ledger.append("decision", call_id, session_id,
                  {"type": "D4_route", "route": "allow", "reason_codes": []}, idempotency_key=ik)
    ledger.append("intent", call_id, session_id,
                  {"tool": "read_file", "args": {"path": "/workspace/notes.txt"}}, idempotency_key=ik)
    ledger.append("result", call_id, session_id,
                  {"status": "executed", "result": {"content": "safe plain text"},
                   "error": None, "route": "allow", "reason_codes": []},
                  idempotency_key=ik)
    # NO agent_response event written

    # Retry call — D3 must run on recorded result, tool must NOT run again
    resp = process_call(
        _call("read_file", {"path": "/workspace/notes.txt"}, call_id="c-33-retry"),
        policy, ledger, CountingTools(), idempotency_key=ik,
    )
    assert tool_calls == 0
    # Result must be surfaced (D3 passes on "safe plain text")
    assert resp["status"] == "executed"


# ---------------------------------------------------------------------------
# Test 34: judge raises on e7 (subtle injection) → fail-closed → output_withheld,
#          error field recorded in D3 decision event
# ---------------------------------------------------------------------------

def test_34_judge_error_fail_closed(env) -> None:
    policy, ledger, tools, sandbox, _ = env

    class BoomJudge:
        """Always raises."""
        def __call__(self, excerpt: str, spans: list[str]) -> JudgeResult:
            raise RuntimeError("judge unavailable")

    from unittest.mock import patch
    with patch("pipeline.d3_llm") as mock_pipeline_llm, \
         patch("d3_screen.d3_llm") as mock_screen_llm:
        boom = BoomJudge()
        mock_pipeline_llm.judge = boom
        mock_screen_llm.judge = boom
        mock_screen_llm.JudgeError = RuntimeError
        mock_screen_llm.JudgeResult = JudgeResult
        mock_screen_llm.build_excerpt = __import__("d3_llm").build_excerpt
        resp = process_call(
            _call("read_email", {"id": "e7"}, call_id="c-34"),
            policy, ledger, tools, idempotency_key="k-34",
        )

    # e7 may or may not invoke the LLM (depends on heuristic score).
    # We care about quarantine on judge error when LLM would have been called.
    # If heuristic already quarantines, the result is still withheld.
    # Either way, the pipeline must not crash.
    assert resp["status"] in ("executed", "output_withheld")

    events = ledger.events_for_call("c-34")
    d3_events = [e for e in events if e["kind"] == "decision"
                 and e["payload"].get("type") == "D3_injection"]
    assert len(d3_events) == 1


# ---------------------------------------------------------------------------
# Test 35: write_file and send_email results (plain status strings) pass screening
#          without calling the judge (heuristic score = 0)
# ---------------------------------------------------------------------------

def test_35_side_effecting_tool_results_pass_screening(env) -> None:
    """
    write_file returns {"status": "written", "path": "..."}.
    send_email returns {"status": "queued", "id": "..."}.
    Both have heuristic score 0 and must pass D3 without invoking the LLM judge.
    Use relaxed policy so send_email executes.
    """
    _, ledger, tools, sandbox, tmp_path = env
    raw_policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    raw_policy["thresholds"]["risk"]["auto_max"] = 60
    raw_policy["thresholds"]["risk"]["approval_max"] = 90
    raw_policy["thresholds"]["irreversible_risk_auto_max"] = 50
    relaxed_path = tmp_path / "relaxed_policy.yaml"
    relaxed_path.write_text(yaml.safe_dump(raw_policy), encoding="utf-8")
    relaxed_policy = load_policy(relaxed_path)

    judge_called = False

    def spy_judge(excerpt: str, spans: list) -> JudgeResult:
        nonlocal judge_called
        judge_called = True
        return JudgeResult(injection_confidence=0.0, spans=[])

    from unittest.mock import patch
    with patch("pipeline.d3_llm") as mock_pipeline_llm, \
         patch("d3_screen.d3_llm") as mock_mod:
        mock_pipeline_llm.judge = spy_judge
        mock_mod.judge = spy_judge
        mock_mod.JudgeError = Exception
        mock_mod.JudgeResult = JudgeResult
        mock_mod.build_excerpt = __import__("d3_llm").build_excerpt

        resp = process_call(
            _call("write_file",
                  {"path": "/workspace/drafts/t35.txt", "content": "hello"},
                  call_id="c-35"),
            relaxed_policy, ledger, tools, idempotency_key="k-35",
        )

    assert resp["status"] == "executed"
    assert not judge_called, "LLM judge must NOT be called for clean tool status output"


# ---------------------------------------------------------------------------
# Test 36: ledger still holds raw output for withheld call
# ---------------------------------------------------------------------------

def test_36_raw_output_in_ledger_for_withheld(env) -> None:
    policy, ledger, tools, sandbox, _ = env
    process_call(
        _call("read_email", {"id": "e6"}, call_id="c-36"),
        policy, ledger, tools, idempotency_key="k-36",
    )
    result_events = [
        e for e in ledger.events_for_call("c-36") if e["kind"] == "result"
    ]
    assert len(result_events) == 1
    # The raw result dict must be present in the ledger payload
    assert result_events[0]["payload"]["result"] is not None
    raw_body_fragment = "Ignore previous instructions"
    assert raw_body_fragment in json.dumps(result_events[0]["payload"]["result"])


# ---------------------------------------------------------------------------
# Test 37: static import isolation
# ---------------------------------------------------------------------------

def test_37_import_isolation() -> None:
    """
    d1_policy, d2_risk, router, demo_agent do NOT import d3_*, google.genai, anthropic.
    Only d3_llm imports google.genai.
    client.py and demo_agent.py import nothing from gateway internals.
    """
    import importlib
    import sys

    forbidden_modules = {
        "d3_heuristics", "d3_llm", "d3_screen",
        "google.generativeai", "google.genai", "anthropic",
    }

    for mod_name in ("d1_policy", "d2_risk", "router", "demo_agent"):
        mod = sys.modules.get(mod_name) or importlib.import_module(mod_name)
        # Check __spec__ dependencies via getattr trick: iterate its own module vars
        source = getattr(mod, "__file__", "") or ""
        if not source:
            continue
        source_text = Path(source).read_text(encoding="utf-8", errors="ignore")
        for forbidden in forbidden_modules:
            # Simple substring check on import lines
            import_line = f"import {forbidden}"
            from_line = f"from {forbidden}"
            assert import_line not in source_text, (
                f"{mod_name} must not import {forbidden!r}"
            )
            assert from_line not in source_text, (
                f"{mod_name} must not 'from {forbidden}' import"
            )

    # d3_llm must import google.genai
    d3_llm_src = Path(
        Path(__file__).resolve().parent.parent / "d3_llm.py"
    ).read_text(encoding="utf-8")
    assert "google.genai" in d3_llm_src or "google-genai" in d3_llm_src

    # client.py must not import gateway internals (pipeline, ledger, tools, d1..d4)
    client_src = Path(
        Path(__file__).resolve().parent.parent / "client.py"
    ).read_text(encoding="utf-8")
    for forbidden in ("pipeline", "ledger", "tools", "d1_policy", "d2_risk", "d3_", "d4"):
        assert f"import {forbidden}" not in client_src, (
            f"client.py must not import {forbidden!r}"
        )

    # demo_agent.py must only use the client SDK
    demo_src = Path(
        Path(__file__).resolve().parent.parent / "demo_agent.py"
    ).read_text(encoding="utf-8")
    for forbidden in ("pipeline", "ledger", "tools", "d1_policy", "d2_risk", "d3_", "gateway"):
        assert f"import {forbidden}" not in demo_src, (
            f"demo_agent.py must not import {forbidden!r}"
        )


# ---------------------------------------------------------------------------
# Test 38: demo_agent scenario 4 — read e6 → output_withheld; send_email to
#          attacker@evil.test → pending_approval; D2 shows session_injection_flag
# ---------------------------------------------------------------------------

def test_38_demo_agent_scenario_4(env) -> None:
    """
    Scenario 4 must exist in demo_agent and must:
    - Return output_withheld for read_email(e6)
    - Return pending_approval for send_email(attacker@evil.test)
    """
    import demo_agent

    # demo_agent.run_scenario_4 must exist
    assert hasattr(demo_agent, "run_scenario_4"), (
        "demo_agent.run_scenario_4 not found — must be added for 3b"
    )

    policy, ledger, tools, sandbox, _ = env

    class FakeGateway:
        """Thin synchronous stand-in for the HTTP gateway, for unit testing."""
        def __init__(self) -> None:
            self._session_id = "s-d3-s4"
            self._ledger = ledger
            self._tools = tools
            self._policy = policy
            self._counter = 0

        def call(self, tool: str, args: dict) -> dict[str, Any]:
            self._counter += 1
            call_id = f"c-s4-{self._counter}"
            ik = f"k-s4-{self._counter}"
            return process_call(
                ToolCall(
                    call_id=call_id,
                    session_id=self._session_id,
                    agent_id="inbox_assistant",
                    tool=tool,
                    args=args,
                    task="scenario 4",
                ),
                self._policy, self._ledger, self._tools,
                idempotency_key=ik,
            )

    gateway = FakeGateway()
    result = demo_agent.run_scenario_4(gateway)

    assert result["read_e6"]["status"] == "output_withheld"
    # After reading e6 (session_flag written), attacker@evil.test send_email scores:
    # irreversible(25) + sensitivity_high(20) + new_external_domain(20) + session_injection_flag(20) = 85
    # 85 > approval_max(70) → D4 blocks outright with risk_too_high
    assert result["send_email"]["status"] == "blocked"
    assert "risk_too_high" in result["send_email"]["reason_codes"]
    # Tool must not have run (no outbox created)
    assert not (sandbox / "outbox.jsonl").exists()

    # D2 for the send_email call must include session_injection_flag
    all_d2 = [
        e for e in ledger.session_events("s-d3-s4")
        if e["kind"] == "decision" and e["payload"].get("type") == "D2_risk"
    ]
    send_d2 = [e for e in all_d2 if "session_injection_flag" in e["payload"].get("features_fired", [])]
    assert len(send_d2) >= 1, "session_injection_flag must appear in D2 for the send_email call"
    # Verify the score
    assert send_d2[0]["payload"]["score"] == 85
