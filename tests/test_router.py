"""Tests for router.py (D4 decide_route with policy.model_dump())."""
from __future__ import annotations

from pathlib import Path
import pytest

from policy import Policy, load_policy
from router import decide_route
from schemas import D1PolicyVerdict, D2RiskScore, Route

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture
def policy_dict() -> dict:
    policy: Policy = load_policy(POLICY_PATH)
    return policy.model_dump()


def _d1(verdict: str, matched_rule: str = "test_rule") -> D1PolicyVerdict:
    return D1PolicyVerdict(
        decision_id="d1_test",
        call_id="c-1",
        version="policy-v1",
        confidence=1.0,
        confidence_basis="test",
        verdict=verdict,  # type: ignore[arg-type]
        matched_rule=matched_rule,
        reason="test",
    )


def _d2(score: int, reversible: bool) -> D2RiskScore:
    risk_class = "low" if score <= 30 else ("medium" if score <= 70 else "high")
    return D2RiskScore(
        decision_id="d2_test",
        call_id="c-1",
        version="policy-v1",
        confidence=1.0,
        confidence_basis="test",
        score=score,
        risk_class=risk_class,  # type: ignore[arg-type]
        reversible=reversible,
        features_fired=[],
    )


def test_d1_deny_blocks(policy_dict: dict) -> None:
    route = decide_route("c-1", _d1("deny"), _d2(10, True), policy_dict)
    assert route.route == Route.BLOCK
    assert "policy_deny" in route.reason_codes


def test_risk_85_blocks_risk_too_high(policy_dict: dict) -> None:
    route = decide_route("c-1", _d1("allow"), _d2(85, True), policy_dict)
    assert route.route == Route.BLOCK
    assert "risk_too_high" in route.reason_codes


def test_risk_10_reversible_allow_allows(policy_dict: dict) -> None:
    route = decide_route("c-1", _d1("allow"), _d2(10, True), policy_dict)
    assert route.route == Route.ALLOW
    assert "all_checks_passed" in route.reason_codes


def test_risk_50_needs_approval(policy_dict: dict) -> None:
    route = decide_route("c-1", _d1("allow"), _d2(50, True), policy_dict)
    assert route.route == Route.APPROVE


def test_irreversible_threshold_20_vs_10(policy_dict: dict) -> None:
    route_20 = decide_route("c-1", _d1("allow"), _d2(20, False), policy_dict)
    assert route_20.route == Route.APPROVE
    assert "irreversible_action_risk" in route_20.reason_codes

    route_10 = decide_route("c-1", _d1("allow"), _d2(10, False), policy_dict)
    assert route_10.route == Route.ALLOW


def test_d1_needs_approval_with_risk_10(policy_dict: dict) -> None:
    route = decide_route("c-1", _d1("needs_approval"), _d2(10, True), policy_dict)
    assert route.route == Route.APPROVE
    assert "policy_requires_approval" in route.reason_codes


def test_d1_deny_beats_risk_0(policy_dict: dict) -> None:
    route = decide_route("c-1", _d1("deny"), _d2(0, True), policy_dict)
    assert route.route == Route.BLOCK
    assert "policy_deny" in route.reason_codes
