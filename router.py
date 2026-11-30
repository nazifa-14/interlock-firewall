"""Reference D4 router: pure, deterministic, fail closed.

Call-time routing only (allow / needs_approval / block), from D1 and D2.
D3 (injection screening) acts on tool OUTPUTS, not on the call; its effect on
later calls arrives through D2's session_injection_flag feature.
No LLM here.
"""
from __future__ import annotations

import uuid

from schemas import D1PolicyVerdict, D2RiskScore, D4Route, Route


def decide_route(call_id: str, d1: D1PolicyVerdict, d2: D2RiskScore, policy: dict) -> D4Route:
    th = policy["thresholds"]
    auto_max = th["risk"]["auto_max"] if d2.reversible else th["irreversible_risk_auto_max"]
    margin = float(abs(d2.score - auto_max))

    def make(route: Route, reasons: list[str]) -> D4Route:
        return D4Route(
            decision_id=f"d4_{uuid.uuid4().hex[:8]}",
            call_id=call_id,
            version=policy["version"],
            confidence=1.0,
            confidence_basis="deterministic rules over D1 and D2 outputs",
            inputs={"d1": d1.verdict, "d2_score": d2.score, "reversible": d2.reversible},
            route=route,
            reason_codes=reasons,
            thresholds_snapshot=th,
            margin_to_threshold=margin,
        )

    # 1. Hard blocks (checked first; nothing can override these)
    if d1.verdict == "deny":
        return make(Route.BLOCK, ["policy_deny"])
    if d2.score > th["risk"]["approval_max"]:
        return make(Route.BLOCK, ["risk_too_high"])

    # 2. Anything uncertain goes to a human
    needs: list[str] = []
    if d1.verdict == "needs_approval":
        needs.append("policy_requires_approval")
    if d2.score > auto_max:
        needs.append("risk_above_auto_threshold" if d2.reversible else "irreversible_action_risk")
    if needs:
        return make(Route.APPROVE, needs)

    # 3. Only now: allow
    return make(Route.ALLOW, ["all_checks_passed"])
