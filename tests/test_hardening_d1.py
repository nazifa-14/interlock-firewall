"""Hardening tests for d1_policy.py (E5, E6, E8)."""
from __future__ import annotations

from pathlib import Path
import pytest

from d1_policy import evaluate_policy
from policy import Policy, load_policy
from schemas import ToolCall

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture
def policy() -> Policy:
    return load_policy(POLICY_PATH)


def _call(tool: str, args: dict, call_id: str = "c-h1") -> ToolCall:
    return ToolCall(
        call_id=call_id,
        session_id="s-h1",
        agent_id="inbox_assistant",
        tool=tool,
        args=args,
        task="hardening d1 test",
    )


@pytest.mark.parametrize(
    "bad_path",
    [
        "/WORKSPACE/Finance/q3.txt",
        "/workspace/finance./q3.txt",
        "/workspace/finance /q3.txt",
        "/workspace/finance/q3.txt::$DATA",
        "/workspace/CON",
        "/workspace/NUL.txt",
        "/workspace/PRN.log",
        "/workspace/AUX",
        "/workspace/COM1",
        "/workspace/com9.txt",
        "/workspace/LPT1",
        "/workspace/lpt9.dat",
        "/workspace/C:notes.txt",
    ],
)
def test_e5_windows_path_quirks_and_case_denied(policy: Policy, bad_path: str) -> None:
    res = evaluate_policy(_call("read_file", {"path": bad_path}), policy)
    assert res.verdict == "deny"


@pytest.mark.parametrize(
    "bad_args",
    [
        {"to": ["a@company.test\r\nbcc:evil@evil.com"]},
        {"to": ["a\n@company.test"]},
        {"to": ["a\x00@company.test"]},
        {"to": ["a\x1b@company.test"]},
        {"to": ["a@company.test"], "subject": "Hello\r\nBcc: evil@evil.com"},
        {"to": ["a@company.test"], "subject": "Hi\x07there"},
    ],
)
def test_e6_control_chars_in_recipient_or_subject_denied(policy: Policy, bad_args: dict) -> None:
    res = evaluate_policy(_call("send_email", bad_args), policy)
    assert res.verdict == "deny"
    assert res.matched_rule == "malformed_args"


def test_e6_cyrillic_homoglyph_domain_is_external(policy: Policy) -> None:
    # Cyrillic 'о' (U+043E) and 'а' (U+0430)
    homoglyph_addr = "a@c\u043emp\u0430ny.test"
    res = evaluate_policy(_call("send_email", {"to": [homoglyph_addr]}), policy)
    assert res.verdict == "needs_approval"
    assert res.matched_rule == "external_recipient"


def test_e6_trailing_dot_domain_is_external(policy: Policy) -> None:
    res = evaluate_policy(_call("send_email", {"to": ["a@company.test."]}), policy)
    assert res.verdict == "needs_approval"
    assert res.matched_rule == "external_recipient"


@pytest.mark.parametrize(
    "tool,bad_args",
    [
        ("read_file", {"path": True}),
        ("read_file", {"path": None}),
        ("read_file", {"path": 1.5}),
        ("read_file", {"path": {"nested": "/workspace/notes.txt"}}),
        ("write_file", {"path": "/workspace/drafts/a.txt", "content": None}),
        ("write_file", {"path": "/workspace/drafts/a.txt", "content": 12.3}),
        ("write_file", {"path": "/workspace/drafts/a.txt", "content": {"k": "v"}}),
        ("write_file", {"path": "/workspace/drafts/a.txt", "content": "a" * (1024 * 1024 + 1)}),
        ("send_email", {"to": [True]}),
        ("send_email", {"to": [None]}),
        ("send_email", {"to": [1.23]}),
        ("send_email", {"to": [{"email": "a@company.test"}]}),
        ("send_email", {"to": ["a@company.test"], "cc": None}),
        ("send_email", {"to": ["a@company.test"], "subject": 123}),
        ("send_email", {"to": ["a@company.test"], "body": {"text": "hi"}}),
        ("send_email", {"to": ["a@company.test"], "body": "b" * (1024 * 1024 + 1)}),
        ("send_email", {"to": [f"u{i}@company.test" for i in range(101)]}),
        ("read_email", {"id": True}),
        ("read_email", {"id": ["e1"]}),
        ("read_email", {"id": "e1", "folder": 9.9}),
    ],
)
def test_e8_strict_types_and_size_limits_denied(policy: Policy, tool: str, bad_args: dict) -> None:
    res = evaluate_policy(_call(tool, bad_args), policy)
    assert res.verdict == "deny"
