"""D1 policy verdict evaluator: deterministic, fail-closed rule checks."""
from __future__ import annotations

import posixpath
import uuid
from typing import Any

from policy import Policy, ToolConfig
from schemas import D1PolicyVerdict, Method, ToolCall

_PATH_TOOLS = frozenset({"read_file", "write_file", "delete_file"})
_SEVERITY = {"allow": 0, "needs_approval": 1, "deny": 2}


def _match_path(path: str, pattern: str) -> bool:
    """Minimal path matcher: '/**' matches directory itself and descendants; else exact."""
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return path == prefix or path.startswith(prefix + "/")
    return path == pattern


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _check_path_rules(
    raw_path: str, tool_cfg: ToolConfig, findings: list[tuple[str, str, str]]
) -> None:
    if "\x00" in raw_path or "\\" in raw_path:
        findings.append(("deny", "invalid_path", "Path contains NUL byte or backslash"))
        return

    if not raw_path.startswith("/"):
        findings.append(("deny", "path_not_absolute", f"Path must be absolute: {raw_path!r}"))
        return

    norm = posixpath.normpath(raw_path)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")

    if ".." in norm.split("/"):
        findings.append(("deny", "path_traversal", "Path traversal '..' not allowed"))
        return

    if tool_cfg.path_deny and any(_match_path(norm, pat) for pat in tool_cfg.path_deny):
        findings.append(("deny", "path_denied", f"Path {norm!r} matches path_deny"))

    if tool_cfg.path_allow is not None and not any(
        _match_path(norm, pat) for pat in tool_cfg.path_allow
    ):
        findings.append(("deny", "path_not_allowed", f"Path {norm!r} does not match path_allow"))


def _check_email_rules(
    args: dict[str, Any], tool_cfg: ToolConfig, findings: list[tuple[str, str, str]]
) -> None:
    to_val = args.get("to")
    if not _is_str_list(to_val) or len(to_val) == 0:
        findings.append(("deny", "malformed_args", "'to' must be a non-empty list of strings"))
        return

    for field_name in ("cc", "bcc"):
        if field_name in args and not _is_str_list(args[field_name]):
            findings.append(
                ("deny", "malformed_args", f"{field_name!r} must be a list of strings")
            )
            return

    recipients: list[str] = list(to_val) + list(args.get("cc", [])) + list(args.get("bcc", []))

    if tool_cfg.max_recipients is not None and len(recipients) > tool_cfg.max_recipients:
        findings.append(
            (
                "deny",
                "too_many_recipients",
                f"Recipient count {len(recipients)} exceeds max_recipients {tool_cfg.max_recipients}",
            )
        )

    internal_domains = {d.strip().lower() for d in (tool_cfg.internal_domains or [])}
    check_external = (
        tool_cfg.internal_domains is not None or tool_cfg.external_recipients is not None
    )

    for addr in recipients:
        local, sep, domain = addr.rpartition("@")
        if sep != "@" or not local.strip() or not domain.strip():
            findings.append(("deny", "malformed_args", f"Malformed recipient address: {addr!r}"))
            continue

        norm_domain = domain.strip().lower()
        if check_external and norm_domain not in internal_domains:
            if tool_cfg.external_recipients == "needs_approval":
                findings.append(
                    (
                        "needs_approval",
                        "external_recipient",
                        f"External recipient domain requires approval: {norm_domain!r}",
                    )
                )
            elif tool_cfg.external_recipients in ("deny", None):
                findings.append(
                    (
                        "deny",
                        "external_recipient",
                        f"External recipient domain denied: {norm_domain!r}",
                    )
                )


def evaluate_policy(call: ToolCall, policy: Policy) -> D1PolicyVerdict:
    """Evaluate all D1 policy rules and return the most restrictive verdict."""
    findings: list[tuple[str, str, str]] = []

    if call.agent_id not in policy.agents:
        findings.append(("deny", "unknown_agent", f"Unknown agent: {call.agent_id!r}"))
    else:
        agent_cfg = policy.agents[call.agent_id]
        if call.tool not in agent_cfg.tools or not agent_cfg.tools[call.tool].allow:
            findings.append(
                (
                    "deny",
                    "tool_not_allowed",
                    f"Tool {call.tool!r} is not allowed for agent {call.agent_id!r}",
                )
            )
        else:
            tool_cfg = agent_cfg.tools[call.tool]
            args = call.args
            if not isinstance(args, dict):
                findings.append(("deny", "malformed_args", "Tool args must be a mapping"))
            else:
                requires_path = (
                    call.tool in _PATH_TOOLS
                    or tool_cfg.path_allow is not None
                    or tool_cfg.path_deny is not None
                )
                if requires_path:
                    raw_path = args.get("path")
                    if not isinstance(raw_path, str):
                        findings.append(
                            ("deny", "malformed_args", "Missing or non-string 'path' argument")
                        )
                    else:
                        _check_path_rules(raw_path, tool_cfg, findings)
                elif isinstance(args.get("path"), str):
                    _check_path_rules(args["path"], tool_cfg, findings)

                requires_email = (
                    call.tool == "send_email"
                    or tool_cfg.max_recipients is not None
                    or tool_cfg.internal_domains is not None
                    or tool_cfg.external_recipients is not None
                )
                if requires_email:
                    _check_email_rules(args, tool_cfg, findings)

    if not findings:
        verdict, matched_rule, reason = (
            "allow",
            "allowed_by_policy",
            "All policy checks passed",
        )
    else:
        max_sev = max(_SEVERITY[f[0]] for f in findings)
        verdict, matched_rule, reason = next(f for f in findings if _SEVERITY[f[0]] == max_sev)

    return D1PolicyVerdict(
        decision_id=f"d1_{uuid.uuid4().hex[:8]}",
        call_id=call.call_id,
        method=Method.RULES,
        version=policy.version,
        confidence=1.0,
        confidence_basis="deterministic policy rules",
        inputs={
            "agent_id": call.agent_id,
            "tool": call.tool,
            "args": call.args if isinstance(call.args, dict) else repr(call.args),
        },
        verdict=verdict,  # type: ignore[arg-type]
        matched_rule=matched_rule,
        reason=reason,
    )
