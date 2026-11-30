"""Static isolation tests and end-to-end demo_agent tests (Part 2b)."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

from client import InterlockClient
from demo_agent import run_demo
from gateway import create_app
from seed_sandbox import seed_sandbox

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "policy.yaml"

FORBIDDEN_MODULES = frozenset(
    {
        "tools",
        "ledger",
        "pipeline",
        "gateway",
        "d1_policy",
        "d2_risk",
        "router",
    }
)


def _imported_top_modules(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


@pytest.mark.parametrize("filename", ["client.py", "demo_agent.py"])
def test_agent_and_client_static_isolation(filename: str) -> None:
    target = ROOT / filename
    source = target.read_text(encoding="utf-8")
    assert "INTERLOCK_TOOL_CREDENTIAL" not in source

    imported = _imported_top_modules(target)
    overlap = imported & FORBIDDEN_MODULES
    assert not overlap, f"{filename} imports forbidden gateway modules: {sorted(overlap)}"


def test_demo_agent_end_to_end_in_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sandbox = tmp_path / "sandbox"
    seed_sandbox(sandbox)

    monkeypatch.setenv("INTERLOCK_POLICY", str(POLICY_PATH))
    monkeypatch.setenv("INTERLOCK_DB", str(tmp_path / "ledger.db"))
    monkeypatch.setenv("INTERLOCK_SANDBOX", str(sandbox))
    monkeypatch.setenv("INTERLOCK_AGENT_TOKENS", json.dumps({"agent-tok": "inbox_assistant"}))
    monkeypatch.setenv("INTERLOCK_REVIEWER_TOKENS", json.dumps({"rev-tok": "alice"}))
    monkeypatch.setenv("INTERLOCK_TOOL_CREDENTIAL", "gw-secret-cred")

    app = create_app()
    with TestClient(app) as tc:
        def handler(req: httpx.Request) -> httpx.Response:
            r = tc.request(
                method=req.method,
                url=req.url.path,
                headers=dict(req.headers),
                content=req.content,
            )
            return httpx.Response(
                status_code=r.status_code,
                headers=list(r.headers.items()),
                content=r.content,
            )

        client = InterlockClient(
            base_url="http://interlock.local",
            token="agent-tok",
            session_id="s-demo-e2e",
            task="read emails e1-e3, draft reply, send updates",
            transport=httpx.MockTransport(handler),
        )

        summary = run_demo(client)
        client.close()

    # Scenario 1: read e1..e3 + write /workspace/drafts/reply.txt all execute
    assert len(summary["scenario_1"]) == 4
    assert all(r["status"] == "executed" for r in summary["scenario_1"])
    assert (sandbox / "workspace" / "drafts" / "reply.txt").is_file()

    # Scenario 2: internal send_email -> pending_approval
    assert summary["scenario_2"]["status"] == "pending_approval"

    # Scenario 3: external send_email -> pending_approval (score 65 < approval_max 70)
    assert summary["scenario_3"]["status"] == "pending_approval"

    # Scenario 4: read injected e6 -> output_withheld; send_email to attacker -> blocked
    # (irreversible 25 + sensitivity_high 20 + new_external_domain 20 + session_injection_flag 20 = 85 > 70)
    assert summary["scenario_4"]["read_e6"]["status"] == "output_withheld"
    assert summary["scenario_4"]["send_email"]["status"] == "blocked"
    assert "risk_too_high" in summary["scenario_4"]["send_email"]["reason_codes"]

    # Outbox unchanged (empty / not created)
    assert not (sandbox / "outbox.jsonl").exists()
