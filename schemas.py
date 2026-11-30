"""Typed decision records for Interlock.

Every decision shares one accountability block (method, version, confidence,
confidence_basis, inputs, ts) so any call can be reconstructed from the ledger.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Method(str, Enum):
    RULES = "rules"
    SCORING = "structured_scoring"
    LLM = "llm"
    HEURISTIC_THEN_LLM = "heuristic_then_llm"


class Route(str, Enum):
    ALLOW = "allow"
    APPROVE = "needs_approval"
    BLOCK = "block"


class ToolCall(BaseModel):
    call_id: str
    session_id: str
    agent_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    task: str = Field(description="The user's stated task for this session")
    ts: datetime = Field(default_factory=_now)


class DecisionBase(BaseModel):
    decision_id: str
    call_id: str
    method: Method
    version: str = Field(description="policy / model / prompt version")
    confidence: float = Field(ge=0, le=1)
    confidence_basis: str
    inputs: dict[str, Any] = Field(default_factory=dict)
    ts: datetime = Field(default_factory=_now)


class D1PolicyVerdict(DecisionBase):
    """Rules. Deterministic, so confidence is 1.0."""
    type: Literal["D1_policy"] = "D1_policy"
    method: Method = Method.RULES
    verdict: Literal["allow", "needs_approval", "deny"]
    matched_rule: str
    reason: str


class D2RiskScore(DecisionBase):
    """Structured scoring over fired features (weights live in policy.yaml)."""
    type: Literal["D2_risk"] = "D2_risk"
    method: Method = Method.SCORING
    score: int = Field(ge=0, le=100)
    risk_class: Literal["low", "medium", "high"]
    reversible: bool
    features_fired: list[str] = Field(default_factory=list)


class D3InjectionScreen(DecisionBase):
    """Screens a tool OUTPUT for instructions aimed at the agent.
    Heuristics first; LLM only when the heuristic result is ambiguous."""
    type: Literal["D3_injection"] = "D3_injection"
    method: Method = Method.HEURISTIC_THEN_LLM
    stage: Literal["heuristic", "llm"]
    injection_confidence: float = Field(ge=0, le=1)
    action: Literal["pass", "warn", "quarantine"]
    spans: list[str] = Field(default_factory=list)
    error: Optional[str] = None   # if the LLM stage failed: fail closed (hold output for a human)


class D4Route(DecisionBase):
    """Call-time routing: rules over D1 and D2 with thresholds. Deterministic."""
    type: Literal["D4_route"] = "D4_route"
    method: Method = Method.RULES
    route: Route
    reason_codes: list[str]
    thresholds_snapshot: dict[str, Any]
    margin_to_threshold: float


class ActionRecord(BaseModel):
    call_id: str
    executed: bool
    idempotency_key: str
    result_summary: str = ""
    snapshot_id: Optional[str] = None     # pre-write snapshot, used by undo
    undo_of: Optional[str] = None         # call_id this action reverses
    error: Optional[str] = None
    ts: datetime = Field(default_factory=_now)


class ApprovalRecord(BaseModel):
    approval_id: str
    call_id: str
    reviewer: Optional[str] = None
    decision: Literal["approve", "reject", "timeout"]
    reason: str = ""                      # required for overrides; stored as a labeled example
    ts: datetime = Field(default_factory=_now)


class GateResult(BaseModel):
    call_id: str
    route: Route
    decisions: list[DecisionBase]
    action: Optional[ActionRecord] = None
