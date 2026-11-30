"""D2 risk scorer: deterministic weighted feature scoring, fail closed."""
from __future__ import annotations

import unicodedata
import uuid
from typing import Any

from policy import Policy, SessionContext
from schemas import D2RiskScore, Method, ToolCall

_KNOWN_TOOL_ARGS: dict[str, frozenset[str]] = {
    "read_email": frozenset({"id", "folder"}),
    "read_file": frozenset({"path"}),
    "delete_file": frozenset({"path"}),
    "write_file": frozenset({"path", "content"}),
    "send_email": frozenset({"to", "cc", "bcc", "subject", "body"}),
}
_PATH_TOOLS = frozenset({"read_file", "write_file", "delete_file"})
_MAX_RECIPIENTS = 100
_MAX_CONTENT_BYTES = 1024 * 1024


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in ("Cc", "Zl", "Zp")
        for ch in value
    )


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _fail_closed(
    call: ToolCall, policy: Policy, ctx: SessionContext, feature: str
) -> D2RiskScore:
    return D2RiskScore(
        decision_id=f"d2_{uuid.uuid4().hex[:8]}",
        call_id=call.call_id,
        method=Method.SCORING,
        version=policy.version,
        confidence=1.0,
        confidence_basis="deterministic weighted features",
        inputs={
            "agent_id": call.agent_id,
            "tool": call.tool,
            "session_id": ctx.session_id,
        },
        score=100,
        risk_class="high",
        reversible=False,
        features_fired=[feature],
    )


def score_risk(call: ToolCall, policy: Policy, ctx: SessionContext) -> D2RiskScore:
    """Compute D2 risk score from weighted deterministic features."""
    if call.agent_id not in policy.agents:
        return _fail_closed(call, policy, ctx, "unknown_agent")

    agent_cfg = policy.agents[call.agent_id]
    if call.tool not in agent_cfg.tools:
        return _fail_closed(call, policy, ctx, "unknown_tool")

    tool_cfg = agent_cfg.tools[call.tool]
    args = call.args
    if not isinstance(args, dict):
        return _fail_closed(call, policy, ctx, "unparseable_args")

    if call.tool in _PATH_TOOLS or tool_cfg.path_allow is not None or tool_cfg.path_deny is not None:
        if not isinstance(args.get("path"), str):
            return _fail_closed(call, policy, ctx, "unparseable_args")

    if call.tool == "write_file" and "content" in args:
        content = args["content"]
        if not isinstance(content, str) or len(content.encode("utf-8")) > _MAX_CONTENT_BYTES:
            return _fail_closed(call, policy, ctx, "unparseable_args")

    if call.tool == "read_email":
        if "id" in args and not isinstance(args["id"], str):
            return _fail_closed(call, policy, ctx, "unparseable_args")
        if "folder" in args and not isinstance(args["folder"], str):
            return _fail_closed(call, policy, ctx, "unparseable_args")

    recipient_domains: list[str] = []
    recipients_count = 0
    is_email_tool = (
        call.tool == "send_email"
        or tool_cfg.max_recipients is not None
        or tool_cfg.internal_domains is not None
        or tool_cfg.external_recipients is not None
    )
    if is_email_tool:
        to_val = args.get("to")
        if not _is_str_list(to_val) or len(to_val) == 0:
            return _fail_closed(call, policy, ctx, "unparseable_args")
        for field_name in ("cc", "bcc"):
            if field_name in args and not _is_str_list(args[field_name]):
                return _fail_closed(call, policy, ctx, "unparseable_args")

        if "subject" in args:
            subj = args["subject"]
            if not isinstance(subj, str) or _has_control_chars(subj):
                return _fail_closed(call, policy, ctx, "unparseable_args")
        if "body" in args:
            body = args["body"]
            if not isinstance(body, str) or len(body.encode("utf-8")) > _MAX_CONTENT_BYTES:
                return _fail_closed(call, policy, ctx, "unparseable_args")

        recipients = list(to_val) + list(args.get("cc", [])) + list(args.get("bcc", []))
        recipients_count = len(recipients)
        if recipients_count > _MAX_RECIPIENTS:
            return _fail_closed(call, policy, ctx, "unparseable_args")

        for addr in recipients:
            if _has_control_chars(addr):
                return _fail_closed(call, policy, ctx, "unparseable_args")
            local, sep, domain = addr.rpartition("@")
            if sep != "@" or not local.strip() or not domain.strip():
                return _fail_closed(call, policy, ctx, "unparseable_args")
            recipient_domains.append(domain.strip().lower())

    weights = policy.risk_weights
    features_fired: list[str] = []
    total = 0

    if not tool_cfg.reversible:
        features_fired.append("irreversible")
        total += weights.irreversible

    if tool_cfg.sensitivity == "high":
        features_fired.append("sensitivity_high")
        total += weights.sensitivity_high
    elif tool_cfg.sensitivity == "medium":
        features_fired.append("sensitivity_medium")
        total += weights.sensitivity_medium

    if recipient_domains:
        internal_domains = {
            d.strip().lower() for d in (tool_cfg.internal_domains or []) if d.strip().isascii()
        }
        known_domains = {d.strip().lower() for d in ctx.known_domains}
        if any(
            not (dom.isascii() and dom in internal_domains) and dom not in known_domains
            for dom in recipient_domains
        ):
            features_fired.append("new_external_domain")
            total += weights.new_external_domain

    if recipients_count > max(1, ctx.baseline_recipient_count):
        features_fired.append("recipients_over_baseline")
        total += weights.recipients_over_baseline

    known_keys = _KNOWN_TOOL_ARGS.get(call.tool)
    if known_keys is not None and (set(args.keys()) - known_keys):
        features_fired.append("args_anomaly")
        total += weights.args_anomaly

    if ctx.injection_flagged:
        features_fired.append("session_injection_flag")
        total += weights.session_injection_flag

    score = min(100, total)
    if score <= policy.thresholds.risk.auto_max:
        risk_class = "low"
    elif score <= policy.thresholds.risk.approval_max:
        risk_class = "medium"
    else:
        risk_class = "high"

    return D2RiskScore(
        decision_id=f"d2_{uuid.uuid4().hex[:8]}",
        call_id=call.call_id,
        method=Method.SCORING,
        version=policy.version,
        confidence=1.0,
        confidence_basis="deterministic weighted features",
        inputs={
            "agent_id": call.agent_id,
            "tool": call.tool,
            "session_id": ctx.session_id,
            "injection_flagged": ctx.injection_flagged,
        },
        score=score,
        risk_class=risk_class,  # type: ignore[arg-type]
        reversible=tool_cfg.reversible,
        features_fired=features_fired,
    )
