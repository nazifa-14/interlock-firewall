"""Interlock call processing pipeline: idempotency, circuit breaker, D1 -> D2 -> D4 -> execute."""
from __future__ import annotations

import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

from d1_policy import evaluate_policy
from d2_risk import score_risk
from ledger import Ledger
from policy import Policy
from router import decide_route
from schemas import D4Route, Route, ToolCall


def _response(
    call_id: str,
    status: str,
    route: str,
    reason_codes: list[str],
    result: Optional[dict[str, Any]] = None,
    approval_id: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "call_id": call_id,
        "status": status,
        "route": route,
        "reason_codes": reason_codes,
        "result": result,
        "approval_id": approval_id,
    }


def _check_idempotency(
    call: ToolCall, ledger: Ledger, idempotency_key: str
) -> Optional[dict[str, Any]]:
    prior = ledger.find_by_idempotency(call.session_id, idempotency_key)
    if not prior:
        return None

    d4_ev = next(
        (
            e
            for e in reversed(prior)
            if e["kind"] == "decision" and e["payload"].get("type") == "D4_route"
        ),
        None,
    )
    prior_route = d4_ev["payload"].get("route", "allow") if d4_ev else "allow"
    prior_reasons = d4_ev["payload"].get("reason_codes", []) if d4_ev else []

    result_ev = next((e for e in reversed(prior) if e["kind"] == "result"), None)
    if result_ev is not None:
        p = result_ev["payload"]
        return _response(
            call_id=result_ev["call_id"],
            status=p["status"],
            route=p.get("route", prior_route),
            reason_codes=p.get("reason_codes", prior_reasons),
            result=p.get("result"),
            approval_id=None,
        )

    intent_ev = next((e for e in reversed(prior) if e["kind"] == "intent"), None)
    if intent_ev is not None:
        ledger.append(
            kind="needs_reconciliation",
            call_id=intent_ev["call_id"],
            session_id=call.session_id,
            idempotency_key=idempotency_key,
            payload={
                "reason": "intent_without_result",
                "original_call_id": intent_ev["call_id"],
            },
        )
        return _response(
            call_id=intent_ev["call_id"],
            status="indeterminate",
            route=prior_route,
            reason_codes=["intent_without_result"],
            result=None,
            approval_id=None,
        )

    approval_ev = next((e for e in reversed(prior) if e["kind"] == "approval_requested"), None)
    if approval_ev is not None:
        p = approval_ev["payload"]
        return _response(
            call_id=approval_ev["call_id"],
            status="pending_approval",
            route="needs_approval",
            reason_codes=p.get("d4", {}).get("reason_codes", prior_reasons),
            result=None,
            approval_id=p["approval_id"],
        )

    if d4_ev is not None and prior_route == Route.BLOCK.value:
        return _response(
            call_id=d4_ev["call_id"],
            status="blocked",
            route=prior_route,
            reason_codes=prior_reasons,
            result=None,
            approval_id=None,
        )

    return None


def process_call(
    call: ToolCall,
    policy: Policy,
    ledger: Ledger,
    tools: Any,
    timeout_s: float = 5.0,
    idempotency_key: Optional[str] = None,
) -> dict[str, Any]:
    """Run one tool call through idempotency, circuit breaker, D1, D2, D4, and execution."""
    if idempotency_key is not None:
        cached = _check_idempotency(call, ledger, idempotency_key)
        if cached is not None:
            return cached

    ctx = ledger.derive_session_context(call.session_id)
    if ctx.blocked_count >= policy.circuit_breaker.max_blocked_calls_per_session:
        ledger.append(
            kind="call_received",
            call_id=call.call_id,
            session_id=call.session_id,
            idempotency_key=idempotency_key,
            payload=call.model_dump(mode="json"),
        )
        cb_decision = D4Route(
            decision_id=f"d4_{uuid.uuid4().hex[:8]}",
            call_id=call.call_id,
            version=policy.version,
            confidence=1.0,
            confidence_basis="circuit breaker over session blocked_count",
            inputs={
                "blocked_count": ctx.blocked_count,
                "limit": policy.circuit_breaker.max_blocked_calls_per_session,
            },
            route=Route.BLOCK,
            reason_codes=["session_frozen"],
            thresholds_snapshot=policy.thresholds.model_dump(),
            margin_to_threshold=0.0,
        )
        ledger.append(
            kind="decision",
            call_id=call.call_id,
            session_id=call.session_id,
            idempotency_key=idempotency_key,
            payload=cb_decision.model_dump(mode="json"),
        )
        return _response(
            call_id=call.call_id,
            status="blocked",
            route=Route.BLOCK.value,
            reason_codes=["session_frozen"],
        )

    ledger.append(
        kind="call_received",
        call_id=call.call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload=call.model_dump(mode="json"),
    )

    d1 = evaluate_policy(call, policy)
    ledger.append(
        kind="decision",
        call_id=call.call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload=d1.model_dump(mode="json"),
    )

    d2 = score_risk(call, policy, ctx)
    ledger.append(
        kind="decision",
        call_id=call.call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload=d2.model_dump(mode="json"),
    )

    d4 = decide_route(call.call_id, d1, d2, policy.model_dump())
    ledger.append(
        kind="decision",
        call_id=call.call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload=d4.model_dump(mode="json"),
    )

    if d4.route == Route.BLOCK:
        return _response(
            call_id=call.call_id,
            status="blocked",
            route=d4.route.value,
            reason_codes=d4.reason_codes,
        )

    if d4.route == Route.APPROVE:
        approval_id = f"apr_{uuid.uuid4().hex[:8]}"
        ledger.append(
            kind="approval_requested",
            call_id=call.call_id,
            session_id=call.session_id,
            idempotency_key=idempotency_key,
            payload={
                "approval_id": approval_id,
                "call": call.model_dump(mode="json"),
                "d1": d1.model_dump(mode="json"),
                "d2": d2.model_dump(mode="json"),
                "d4": d4.model_dump(mode="json"),
            },
        )
        return _response(
            call_id=call.call_id,
            status="pending_approval",
            route=d4.route.value,
            reason_codes=d4.reason_codes,
            approval_id=approval_id,
        )

    ledger.append(
        kind="intent",
        call_id=call.call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload={"tool": call.tool, "args": call.args},
    )

    try:
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(tools.execute, call.tool, call.args)
        try:
            raw_result = future.result(timeout=timeout_s)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        if not isinstance(raw_result, dict):
            raise TypeError(f"Tool returned non-dict result: {type(raw_result).__name__}")
        json.dumps(raw_result, allow_nan=False)
    except Exception as exc:
        ledger.append(
            kind="result",
            call_id=call.call_id,
            session_id=call.session_id,
            idempotency_key=idempotency_key,
            payload={
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "result": None,
                "route": d4.route.value,
                "reason_codes": d4.reason_codes,
            },
        )
        return _response(
            call_id=call.call_id,
            status="error",
            route=d4.route.value,
            reason_codes=d4.reason_codes,
        )

    ledger.append(
        kind="result",
        call_id=call.call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload={
            "status": "executed",
            "result": raw_result,
            "error": None,
            "route": d4.route.value,
            "reason_codes": d4.reason_codes,
        },
    )
    return _response(
        call_id=call.call_id,
        status="executed",
        route=d4.route.value,
        reason_codes=d4.reason_codes,
        result=raw_result,
    )
