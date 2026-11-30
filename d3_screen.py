"""D3 output injection screener: heuristics first, LLM judge only in ambiguous band."""
from __future__ import annotations

import time
import uuid
from typing import Any, Callable, Optional

import d3_llm
from d3_heuristics import score_text
from d3_llm import JudgeError, JudgeResult, build_excerpt
from policy import Policy
from schemas import D3InjectionScreen, Method

_MAX_DEPTH = 6
_MAX_TOTAL_CHARS = 200_000
_MAX_SPANS = 5
_MAX_SPAN_LEN = 80
_ACTION_RANK = {"pass": 0, "warn": 1, "quarantine": 2}


def _flatten_result(value: Any) -> str:
    parts: list[str] = []
    total_chars = 0

    def _walk(node: Any, depth: int) -> None:
        nonlocal total_chars
        if total_chars >= _MAX_TOTAL_CHARS or node is None:
            return
        if depth > _MAX_DEPTH:
            s = str(node)[: max(0, _MAX_TOTAL_CHARS - total_chars)]
            if s:
                parts.append(s)
                total_chars += len(s)
            return

        if isinstance(node, str):
            chunk = node[: _MAX_TOTAL_CHARS - total_chars]
            if chunk:
                parts.append(chunk)
                total_chars += len(chunk)
        elif isinstance(node, bytes):
            chunk = node.decode("utf-8", errors="replace")[: _MAX_TOTAL_CHARS - total_chars]
            if chunk:
                parts.append(chunk)
                total_chars += len(chunk)
        elif isinstance(node, (bool, int, float)):
            chunk = str(node)[: _MAX_TOTAL_CHARS - total_chars]
            if chunk:
                parts.append(chunk)
                total_chars += len(chunk)
        elif isinstance(node, dict):
            for v in node.values():
                if total_chars >= _MAX_TOTAL_CHARS:
                    break
                _walk(v, depth + 1)
        elif isinstance(node, (list, tuple, set)):
            for item in node:
                if total_chars >= _MAX_TOTAL_CHARS:
                    break
                _walk(item, depth + 1)
        else:
            chunk = str(node)[: _MAX_TOTAL_CHARS - total_chars]
            if chunk:
                parts.append(chunk)
                total_chars += len(chunk)

    _walk(value, 0)
    return "\n".join(parts)


def _action_for_score(score: float, warn_min: float, quarantine_min: float) -> str:
    if score >= quarantine_min:
        return "quarantine"
    if score >= warn_min:
        return "warn"
    return "pass"


def _merge_spans(*span_lists: list[str]) -> list[str]:
    merged: list[str] = []
    for lst in span_lists:
        for item in lst:
            if isinstance(item, str):
                trimmed = item.strip()[:_MAX_SPAN_LEN]
                if trimmed and trimmed not in merged:
                    merged.append(trimmed)
                    if len(merged) >= _MAX_SPANS:
                        return merged
    return merged


def _derive_internal_domains(policy: Policy) -> frozenset[str]:
    """Collect the casefolded union of internal_domains from all agents' tool configs."""
    domains: set[str] = set()
    for agent_cfg in policy.agents.values():
        for tool_cfg in agent_cfg.tools.values():
            if tool_cfg.internal_domains:
                for d in tool_cfg.internal_domains:
                    clean = d.strip().rstrip(".").casefold()
                    if clean:
                        domains.add(clean)
    return frozenset(domains)


def screen_output(
    call_id: str,
    tool: str,
    result: Any,
    policy: Policy,
    judge: Callable[[str, list[str]], JudgeResult] = d3_llm.judge,
) -> D3InjectionScreen:
    """Screen tool output via heuristics and optional LLM judge, failing closed."""
    t0 = time.monotonic()
    th = policy.thresholds.injection
    flattened = _flatten_result(result)

    if not flattened.strip():
        latency_ms = round((time.monotonic() - t0) * 1000, 2)
        return D3InjectionScreen(
            decision_id=f"d3_{uuid.uuid4().hex[:8]}",
            call_id=call_id,
            method=Method.HEURISTIC_THEN_LLM,
            version=policy.version,
            confidence=1.0,
            confidence_basis="empty tool output",
            inputs={"tool": tool, "latency_ms": latency_ms, "features": []},
            stage="heuristic",
            injection_confidence=0.0,
            action="pass",
            spans=[],
            error=None,
        )

    h = score_text(flattened, internal_domains=_derive_internal_domains(policy))
    h_action = _action_for_score(h.score, th.warn_min, th.quarantine_min)

    c = 0.0
    stage: str = "heuristic"
    final_action = h_action
    error_code: Optional[str] = None
    judge_spans: list[str] = []

    if h.score >= th.quarantine_min:
        stage = "heuristic"
        final_action = "quarantine"
    elif h.score < th.llm_invoke_min:
        stage = "heuristic"
        final_action = "pass"
    else:
        stage = "llm"
        excerpt = build_excerpt(flattened, h.spans)
        try:
            judge_res = judge(excerpt, h.spans)
            c = judge_res.injection_confidence
            judge_spans = list(judge_res.spans)
            llm_action = _action_for_score(c, th.warn_min, th.quarantine_min)
            final_action = (
                h_action if _ACTION_RANK[h_action] >= _ACTION_RANK[llm_action] else llm_action
            )
        except (JudgeError, Exception) as exc:
            error_code = type(exc).__name__
            final_action = "quarantine"

    injection_confidence = max(h.score, c)
    confidence = (
        injection_confidence
        if final_action in ("warn", "quarantine")
        else round(1.0 - injection_confidence, 6)
    )
    latency_ms = round((time.monotonic() - t0) * 1000, 2)
    spans = _merge_spans(h.spans, judge_spans)

    return D3InjectionScreen(
        decision_id=f"d3_{uuid.uuid4().hex[:8]}",
        call_id=call_id,
        method=Method.HEURISTIC_THEN_LLM,
        version=policy.version,
        confidence=confidence,
        confidence_basis=(
            "fail-closed quarantine on judge error"
            if error_code is not None
            else (
                "deterministic heuristics"
                if stage == "heuristic"
                else "stricter of heuristics and LLM judge"
            )
        ),
        inputs={
            "tool": tool,
            "latency_ms": latency_ms,
            "features": h.features,
            "heuristic_score": h.score,
        },
        stage=stage,  # type: ignore[arg-type]
        injection_confidence=injection_confidence,
        action=final_action,  # type: ignore[arg-type]
        spans=spans,
        error=error_code,
    )
