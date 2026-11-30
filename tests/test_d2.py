"""Tests for d2_risk.py (Step 1: written before implementation)."""
from __future__ import annotations

from pathlib import Path
import pytest

from d2_risk import score_risk
from policy import Policy, SessionContext, load_policy
from schemas import D2RiskScore, Method, ToolCall

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture
def policy() -> Policy:
    return load_policy(POLICY_PATH)


def _call(tool: str, args: dict, agent_id: str = "inbox_assistant", call_id: str = "c-1") -> ToolCall:
    return ToolCall(
        call_id=call_id,
        session_id="s-1",
        agent_id=agent_id,
        tool=tool,
        args=args,
        task="help with inbox",
    )


def test_read_email_low_score(policy: Policy) -> None:
    ctx = SessionContext(session_id="s-1")
    res = score_risk(_call("read_email", {"id": "msg-1"}), policy, ctx)
    assert isinstance(res, D2RiskScore)
    assert res.method == Method.SCORING
    assert res.confidence == 1.0
    assert res.confidence_basis == "deterministic weighted features"
    assert res.reversible is True
    assert res.score == policy.risk_weights.sensitivity_medium
    assert res.risk_class == "low"
    assert res.features_fired == ["sensitivity_medium"]


def test_send_email_new_external_domain_features(policy: Policy) -> None:
    ctx = SessionContext(session_id="s-1")
    res = score_risk(_call("send_email", {"to": ["a@gmail.com"]}), policy, ctx)
    assert res.reversible is False
    assert "irreversible" in res.features_fired
    assert "sensitivity_high" in res.features_fired
    assert "new_external_domain" in res.features_fired
    expected = (
        policy.risk_weights.irreversible
        + policy.risk_weights.sensitivity_high
        + policy.risk_weights.new_external_domain
    )
    assert res.score == expected


def test_injection_flagged_adds_exact_weight(policy: Policy) -> None:
    call = _call("send_email", {"to": ["a@gmail.com"]})
    clean_ctx = SessionContext(session_id="s-1", injection_flagged=False)
    flagged_ctx = SessionContext(session_id="s-1", injection_flagged=True)

    res_clean = score_risk(call, policy, clean_ctx)
    res_flagged = score_risk(call, policy, flagged_ctx)

    assert "session_injection_flag" in res_flagged.features_fired
    assert res_flagged.score - res_clean.score == policy.risk_weights.session_injection_flag


def test_unknown_tool_fails_closed_score_100_high(policy: Policy) -> None:
    ctx = SessionContext(session_id="s-1")
    res = score_risk(_call("nuke_database", {}), policy, ctx)
    assert res.score == 100
    assert res.risk_class == "high"
    assert res.reversible is False


def test_score_never_exceeds_100(policy: Policy) -> None:
    ctx = SessionContext(session_id="s-1", baseline_recipient_count=1, injection_flagged=True)
    res = score_risk(
        _call(
            "send_email",
            {"to": ["a@gmail.com", "b@yahoo.com"], "unexpected_key": "x"},
        ),
        policy,
        ctx,
    )
    # 25 + 20 + 20 + 15 + 10 + 20 = 110 -> capped at 100
    assert res.score == 100
    assert res.risk_class == "high"


def test_unexpected_extra_arg_key_fires_args_anomaly(policy: Policy) -> None:
    ctx = SessionContext(session_id="s-1")
    res = score_risk(_call("read_email", {"id": "1", "secret_debug": True}), policy, ctx)
    assert "args_anomaly" in res.features_fired
    assert res.score == policy.risk_weights.sensitivity_medium + policy.risk_weights.args_anomaly
