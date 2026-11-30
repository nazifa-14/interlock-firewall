"""Interlock call processing pipeline: atomic claim, idempotency, circuit breaker, D1 -> D2 -> D4 -> execute -> D3."""
from __future__ import annotations

import hashlib
import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

import d3_llm
from d1_policy import evaluate_policy
from d2_risk import score_risk
from d3_screen import screen_output
from ledger import Ledger
from policy import Policy
from router import decide_route
from schemas import D3InjectionScreen, D4Route, Method, Route, ToolCall
from tools import is_side_effecting

_IN_FLIGHT_LOCK = threading.Lock()
_IN_FLIGHT: set[tuple[int, str, str]] = set()


def _in_flight_key(
    ledger: Ledger, session_id: str, idempotency_key: Optional[str]
) -> Optional[tuple[int, str, str]]:
    if idempotency_key is None:
        return None
    return (id(ledger), session_id, idempotency_key)


def _canonical_call_hash(tool: str, args: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"tool": tool, "args": args},
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _response(
    call_id: str,
    status: str,
    route: str,
    reason_codes: list[str],
    result: Optional[dict[str, Any]] = None,
    approval_id: Optional[str] = None,
    output_warning: bool = False,
) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "call_id": call_id,
        "status": status,
        "route": route,
        "reason_codes": reason_codes,
        "result": result,
        "approval_id": approval_id,
    }
    if output_warning:
        resp["output_warning"] = True
    return resp


def _run_d3_and_write(
    call_id: str,
    session_id: str,
    idempotency_key: Optional[str],
    tool: str,
    raw_result: dict[str, Any],
    route: str,
    reason_codes: list[str],
    policy: Policy,
    ledger: Ledger,
    judge: Optional[Callable] = None,
) -> dict[str, Any]:
    """Screen raw_result through D3, write decision+agent_response events, return agent-facing response.

    Never exposes confidence, spans or reasons in the agent-facing response.
    Fails closed: any error in D3 itself leads to output_withheld.
    """
    if judge is None:
        judge = d3_llm.judge
    try:
        d3: D3InjectionScreen = screen_output(call_id, tool, raw_result, policy, judge=judge)
    except Exception as exc:
        # Fail closed: D3 crash → quarantine
        d3 = D3InjectionScreen(
            decision_id=f"d3_{uuid.uuid4().hex[:8]}",
            call_id=call_id,
            method=Method.HEURISTIC_THEN_LLM,
            version=policy.version,
            confidence=1.0,
            confidence_basis="fail-closed: D3 raised during pipeline",
            inputs={"tool": tool, "error": str(exc)},
            stage="heuristic",
            injection_confidence=1.0,
            action="quarantine",
            spans=[],
            error=type(exc).__name__,
        )

    ledger.append(
        kind="decision",
        call_id=call_id,
        session_id=session_id,
        idempotency_key=idempotency_key,
        payload=d3.model_dump(mode="json"),
    )

    if d3.action in ("warn", "quarantine") or d3.error is not None:
        ledger.append(
            kind="session_flag",
            call_id=None,
            session_id=session_id,
            idempotency_key=None,
            payload={"injection_flagged": True, "call_id": call_id, "d3_action": d3.action},
        )

    if d3.action == "pass" and d3.error is None:
        agent_resp = _response(
            call_id=call_id,
            status="executed",
            route=route,
            reason_codes=reason_codes,
            result=raw_result,
        )
    elif d3.action == "warn" and d3.error is None:
        agent_resp = _response(
            call_id=call_id,
            status="executed",
            route=route,
            reason_codes=reason_codes,
            result=raw_result,
            output_warning=True,
        )
    else:
        # quarantine or error → withhold output from agent
        agent_resp = {
            "call_id": call_id,
            "status": "output_withheld",
            "route": route,
            "reason_codes": reason_codes,
            "result": None,
            "approval_id": None,
            "message": "Tool output withheld by Interlock pending review.",
        }

    ledger.append(
        kind="agent_response",
        call_id=call_id,
        session_id=session_id,
        idempotency_key=idempotency_key,
        payload=agent_resp,
    )
    return agent_resp


def _resolve_duplicate(
    call: ToolCall,
    ledger: Ledger,
    idempotency_key: str,
    current_hash: str,
    policy: Optional["Policy"] = None,
) -> dict[str, Any]:
    prior = ledger.find_by_idempotency(call.session_id, idempotency_key)
    cr_ev = next((e for e in prior if e["kind"] == "call_received"), None)
    ref_call_id = cr_ev["call_id"] if cr_ev and cr_ev.get("call_id") else call.call_id

    if cr_ev is not None:
        cr_payload = cr_ev["payload"]
        if "args_hash" in cr_payload:
            existing_hash = cr_payload["args_hash"]
        elif "tool" in cr_payload:
            existing_hash = _canonical_call_hash(cr_payload["tool"], cr_payload.get("args", {}))
        else:
            existing_hash = None

        if existing_hash != current_hash:
            return _response(
                call_id=ref_call_id,
                status="conflict",
                route="block",
                reason_codes=["idempotency_key_reuse"],
            )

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
        # Check whether D3 screening already ran (agent_response written)
        agent_resp_ev = next((e for e in reversed(prior) if e["kind"] == "agent_response"), None)
        if agent_resp_ev is not None:
            # Return the exact agent-facing response that was recorded
            return dict(agent_resp_ev["payload"])

        # Crash recovery: result exists but no agent_response — re-run D3 on stored result.
        # The tool must NOT be re-run.
        p = result_ev["payload"]
        raw = p.get("result")
        if p.get("status") == "executed" and isinstance(raw, dict):
            # Re-run D3 on the raw result from the ledger
            if policy is not None:
                return _run_d3_and_write(
                    call_id=result_ev["call_id"],
                    session_id=call.session_id,
                    idempotency_key=idempotency_key,
                    tool=p.get("tool", call.tool),
                    raw_result=raw,
                    route=p.get("route", prior_route),
                    reason_codes=p.get("reason_codes", prior_reasons),
                    policy=policy,
                    ledger=ledger,
                )
            # No policy available — return recorded result directly (safe default)
            return _response(
                call_id=result_ev["call_id"],
                status=p["status"],
                route=p.get("route", prior_route),
                reason_codes=p.get("reason_codes", prior_reasons),
                result=raw,
                approval_id=None,
            )
        # Non-executed result (error etc.) — return directly without D3
        return _response(
            call_id=result_ev["call_id"],
            status=p["status"],
            route=p.get("route", prior_route),
            reason_codes=p.get("reason_codes", prior_reasons),
            result=raw,
            approval_id=None,
        )

    reconcile_ev = next(
        (e for e in reversed(prior) if e["kind"] == "needs_reconciliation"), None
    )
    if reconcile_ev is not None:
        return _response(
            call_id=reconcile_ev["call_id"] or ref_call_id,
            status="indeterminate",
            route=prior_route,
            reason_codes=prior_reasons or ["needs_reconciliation"],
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

    flight_key = _in_flight_key(ledger, call.session_id, idempotency_key)
    with _IN_FLIGHT_LOCK:
        active = flight_key is not None and flight_key in _IN_FLIGHT

    if active:
        return _response(
            call_id=ref_call_id,
            status="in_progress",
            route=prior_route,
            reason_codes=["in_progress"],
            result=None,
            approval_id=None,
        )

    intent_ev = next((e for e in reversed(prior) if e["kind"] == "intent"), None)
    target_call_id = intent_ev["call_id"] if intent_ev else ref_call_id
    ledger.append(
        kind="needs_reconciliation",
        call_id=target_call_id,
        session_id=call.session_id,
        idempotency_key=idempotency_key,
        payload={
            "reason": "intent_without_result",
            "original_call_id": target_call_id,
        },
    )
    return _response(
        call_id=target_call_id,
        status="indeterminate",
        route=prior_route,
        reason_codes=["intent_without_result"],
        result=None,
        approval_id=None,
    )


def _tool_is_side_effecting(tools: Any, tool_name: str) -> bool:
    checker = getattr(tools, "is_side_effecting", None)
    if callable(checker):
        return bool(checker(tool_name))
    return is_side_effecting(tool_name)


def process_call(
    call: ToolCall,
    policy: Policy,
    ledger: Ledger,
    tools: Any,
    timeout_s: float = 5.0,
    idempotency_key: Optional[str] = None,
) -> dict[str, Any]:
    """Run one tool call through atomic claim, circuit breaker, D1, D2, D4, and execution."""
    try:
        current_hash = _canonical_call_hash(call.tool, call.args)
    except (TypeError, ValueError):
        return _response(
            call_id=call.call_id,
            status="blocked",
            route=Route.BLOCK.value,
            reason_codes=["malformed_args"],
        )

    call_received_payload = {**call.model_dump(mode="json"), "args_hash": current_hash}

    # Derive context before claiming so blocked_count reflects prior calls only
    ctx = ledger.derive_session_context(call.session_id)

    claim_status, _ = ledger.claim_call_received(
        call_id=call.call_id,
        session_id=call.session_id,
        agent_id=call.agent_id,
        payload=call_received_payload,
        idempotency_key=idempotency_key,
    )

    if claim_status == "wrong_agent":
        return _response(
            call_id=call.call_id,
            status="forbidden",
            route=Route.BLOCK.value,
            reason_codes=["session_owner_mismatch"],
        )

    if claim_status == "duplicate":
        assert idempotency_key is not None
        return _resolve_duplicate(call, ledger, idempotency_key, current_hash, policy)

    flight_key = _in_flight_key(ledger, call.session_id, idempotency_key)
    if flight_key is not None:
        with _IN_FLIGHT_LOCK:
            _IN_FLIGHT.add(flight_key)

    try:
        if ctx.blocked_count >= policy.circuit_breaker.max_blocked_calls_per_session:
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

        try:
            ledger.append(
                kind="intent",
                call_id=call.call_id,
                session_id=call.session_id,
                idempotency_key=idempotency_key,
                payload={"tool": call.tool, "args": call.args},
            )
        except Exception:
            return _response(
                call_id=call.call_id,
                status="error",
                route=d4.route.value,
                reason_codes=["intent_commit_failed"],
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
            if _tool_is_side_effecting(tools, call.tool):
                ledger.append(
                    kind="needs_reconciliation",
                    call_id=call.call_id,
                    session_id=call.session_id,
                    idempotency_key=idempotency_key,
                    payload={
                        "reason": f"{type(exc).__name__}: {exc}",
                        "original_call_id": call.call_id,
                        "tool": call.tool,
                    },
                )
                return _response(
                    call_id=call.call_id,
                    status="indeterminate",
                    route=d4.route.value,
                    reason_codes=d4.reason_codes,
                )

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

        # D3: screen the executed result for injection before returning to the agent
        return _run_d3_and_write(
            call_id=call.call_id,
            session_id=call.session_id,
            idempotency_key=idempotency_key,
            tool=call.tool,
            raw_result=raw_result,
            route=d4.route.value,
            reason_codes=d4.reason_codes,
            policy=policy,
            ledger=ledger,
        )
    finally:
        if flight_key is not None:
            with _IN_FLIGHT_LOCK:
                _IN_FLIGHT.discard(flight_key)
