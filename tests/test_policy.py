"""Tests for policy.py (Step 1: written before implementation)."""
from __future__ import annotations

from pathlib import Path
import yaml
import pytest

from policy import Policy, PolicyError, SessionContext, load_policy

POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


def _load_raw_policy() -> dict:
    with POLICY_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_valid_policy_loads() -> None:
    policy = load_policy(POLICY_PATH)
    assert isinstance(policy, Policy)
    assert policy.version == "policy-v1"
    assert policy.thresholds.risk.auto_max == 30
    assert policy.thresholds.risk.approval_max == 70
    assert policy.thresholds.irreversible_risk_auto_max == 15
    assert policy.thresholds.injection.llm_invoke_min == 0.2
    assert policy.thresholds.injection.warn_min == 0.4
    assert policy.thresholds.injection.quarantine_min == 0.7
    assert "inbox_assistant" in policy.agents
    assert policy.agents["inbox_assistant"].tools["delete_file"].allow is False

    ctx = SessionContext(session_id="sess-1")
    assert ctx.known_domains == set()
    assert ctx.baseline_recipient_count == 1
    assert ctx.injection_flagged is False
    assert ctx.blocked_count == 0


def test_missing_file_raises_policy_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"
    with pytest.raises(PolicyError):
        load_policy(missing)


def test_invalid_yaml_raises_policy_error(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("version: [unclosed\n  foo: : bar", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(bad_yaml)


def test_risk_thresholds_out_of_order_raises_policy_error(tmp_path: Path) -> None:
    data = _load_raw_policy()
    data["thresholds"]["risk"]["auto_max"] = 80
    data["thresholds"]["risk"]["approval_max"] = 70
    p = tmp_path / "bad_risk_order.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p)

    data2 = _load_raw_policy()
    data2["thresholds"]["irreversible_risk_auto_max"] = 40
    p2 = tmp_path / "bad_irrev_order.yaml"
    p2.write_text(yaml.safe_dump(data2), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p2)


def test_injection_thresholds_out_of_order_raises_policy_error(tmp_path: Path) -> None:
    data = _load_raw_policy()
    data["thresholds"]["injection"]["llm_invoke_min"] = 0.4
    data["thresholds"]["injection"]["warn_min"] = 0.4
    p = tmp_path / "bad_inj_order.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p)

    data2 = _load_raw_policy()
    data2["thresholds"]["injection"]["warn_min"] = 0.75
    p2 = tmp_path / "bad_inj_order_2.yaml"
    p2.write_text(yaml.safe_dump(data2), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p2)


def test_unknown_tool_config_key_raises_policy_error(tmp_path: Path) -> None:
    data = _load_raw_policy()
    data["agents"]["inbox_assistant"]["tools"]["read_file"]["unknown_key"] = True
    p = tmp_path / "unknown_tool_key.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p)


def test_missing_required_key_and_wrong_type_raise_policy_error(tmp_path: Path) -> None:
    data = _load_raw_policy()
    del data["thresholds"]
    p = tmp_path / "missing_key.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p)

    data2 = _load_raw_policy()
    data2["agents"]["inbox_assistant"]["tools"]["read_file"]["allow"] = "yes"
    p2 = tmp_path / "wrong_type.yaml"
    p2.write_text(yaml.safe_dump(data2), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(p2)
