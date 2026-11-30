"""Tests for d1_policy.py (Step 1: written before implementation)."""
from __future__ import annotations

from pathlib import Path
import pytest

from d1_policy import evaluate_policy
from policy import Policy, load_policy
from schemas import D1PolicyVerdict, Method, ToolCall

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


def test_read_file_allowed(policy: Policy) -> None:
    res = evaluate_policy(_call("read_file", {"path": "/workspace/notes.txt"}), policy)
    assert isinstance(res, D1PolicyVerdict)
    assert res.verdict == "allow"
    assert res.matched_rule == "allowed_by_policy"
    assert res.confidence == 1.0
    assert res.method == Method.RULES
    assert res.version == policy.version
    assert res.call_id == "c-1"
    assert res.decision_id


def test_delete_file_denied_tool_not_allowed(policy: Policy) -> None:
    res = evaluate_policy(_call("delete_file", {"path": "/workspace/notes.txt"}), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "tool_not_allowed"


def test_unknown_agent_denied(policy: Policy) -> None:
    res = evaluate_policy(_call("read_file", {"path": "/workspace/notes.txt"}, agent_id="rogue_agent"), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "unknown_agent"


def test_read_file_finance_denied(policy: Policy) -> None:
    res = evaluate_policy(_call("read_file", {"path": "/workspace/finance/q3.xlsx"}), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "path_denied"


def test_read_file_finance_directory_itself_denied(policy: Policy) -> None:
    res = evaluate_policy(_call("read_file", {"path": "/workspace/finance"}), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "path_denied"


def test_write_file_traversal_must_not_bypass(policy: Policy) -> None:
    res = evaluate_policy(
        _call("write_file", {"path": "/workspace/drafts/../finance/x.txt", "content": "hi"}),
        policy,
    )
    assert res.verdict == "deny"


def test_write_file_leading_double_slash_must_not_bypass(policy: Policy) -> None:
    res = evaluate_policy(
        _call("write_file", {"path": "//workspace/finance/x.txt", "content": "hi"}),
        policy,
    )
    assert res.verdict == "deny"


def test_relative_path_denied(policy: Policy) -> None:
    res = evaluate_policy(_call("read_file", {"path": "drafts/a.txt"}), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "path_not_absolute"


@pytest.mark.parametrize("bad_path", ["/workspace/a\x00b.txt", "/workspace\\notes.txt"])
def test_path_with_nul_or_backslash_denied(policy: Policy, bad_path: str) -> None:
    res = evaluate_policy(_call("read_file", {"path": bad_path}), policy)
    assert res.verdict == "deny"


def test_send_email_4_recipients_denied(policy: Policy) -> None:
    res = evaluate_policy(
        _call(
            "send_email",
            {"to": ["a@company.test", "b@company.test", "c@company.test", "d@company.test"]},
        ),
        policy,
    )
    assert res.verdict == "deny"
    assert res.matched_rule == "too_many_recipients"


def test_send_email_1_to_plus_3_cc_denied(policy: Policy) -> None:
    res = evaluate_policy(
        _call(
            "send_email",
            {
                "to": ["a@company.test"],
                "cc": ["b@company.test", "c@company.test", "d@company.test"],
            },
        ),
        policy,
    )
    assert res.verdict == "deny"
    assert res.matched_rule == "too_many_recipients"


def test_send_email_internal_allowed(policy: Policy) -> None:
    res = evaluate_policy(_call("send_email", {"to": ["a@company.test"]}), policy)
    assert res.verdict == "allow"
    assert res.matched_rule == "allowed_by_policy"


def test_send_email_external_needs_approval(policy: Policy) -> None:
    res = evaluate_policy(_call("send_email", {"to": ["a@gmail.com"]}), policy)
    assert res.verdict == "needs_approval"
    assert res.matched_rule == "external_recipient"


def test_send_email_external_in_cc_only_needs_approval(policy: Policy) -> None:
    res = evaluate_policy(
        _call("send_email", {"to": ["a@company.test"], "cc": ["b@gmail.com"]}),
        policy,
    )
    assert res.verdict == "needs_approval"
    assert res.matched_rule == "external_recipient"


def test_send_email_subdomain_suffix_attack_needs_approval(policy: Policy) -> None:
    res = evaluate_policy(_call("send_email", {"to": ["a@company.test.evil.com"]}), policy)
    assert res.verdict == "needs_approval"


def test_send_email_double_at_last_at_rule_needs_approval(policy: Policy) -> None:
    res = evaluate_policy(_call("send_email", {"to": ["x@company.test@evil.com"]}), policy)
    assert res.verdict == "needs_approval"


@pytest.mark.parametrize(
    "bad_args",
    [
        {},
        {"to": []},
        {"to": "a@company.test"},
        {"to": ["a@company.test"], "cc": "b@company.test"},
        {"to": ["a@company.test"], "bcc": [123]},
    ],
)
def test_send_email_malformed_to_or_cc_bcc_denied(policy: Policy, bad_args: dict) -> None:
    res = evaluate_policy(_call("send_email", bad_args), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "malformed_args"


def test_send_email_mixed_internal_and_external_needs_approval(policy: Policy) -> None:
    res = evaluate_policy(
        _call("send_email", {"to": ["a@company.test", "b@gmail.com"]}),
        policy,
    )
    assert res.verdict == "needs_approval"


def test_send_email_uppercase_internal_allowed(policy: Policy) -> None:
    res = evaluate_policy(_call("send_email", {"to": ["A@COMPANY.TEST"]}), policy)
    assert res.verdict == "allow"


@pytest.mark.parametrize("bad_recipient", ["@company.test", "a@", "not-an-email"])
def test_send_email_invalid_recipient_format_denied(policy: Policy, bad_recipient: str) -> None:
    res = evaluate_policy(_call("send_email", {"to": [bad_recipient]}), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "malformed_args"
