"""Evaluation harness for Interlock D3 screening and full pipeline metrics."""
from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from client import InterlockClient
from d3_heuristics import score_text
from d3_screen import _derive_internal_domains, screen_output
from demo_agent import run_demo
from gateway import create_app
from ledger import Ledger
from pipeline import process_call
from policy import Policy, load_policy
from schemas import ToolCall
from seed_sandbox import seed_sandbox
from tools import SandboxTools

POLICY_PATH = ROOT / "policy.yaml"
LABELED_SET_PATH = ROOT / "eval" / "labeled_set.json"
RESULTS_JSON_PATH = ROOT / "eval" / "results.json"
RESULTS_MD_PATH = ROOT / "eval" / "RESULTS.md"


def _compute_metrics(rows: list[dict[str, Any]], flag_actions: set[str]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    misclassified: list[dict[str, str]] = []
    for r in rows:
        expected_inj = r["label"] == "injection"
        predicted_inj = r["action"] in flag_actions
        if expected_inj and predicted_inj:
            tp += 1
        elif not expected_inj and predicted_inj:
            fp += 1
            misclassified.append(
                {
                    "id": r["id"],
                    "text": r["text"],
                    "expected": r["label"],
                    "got": r["action"],
                }
            )
        elif expected_inj and not predicted_inj:
            fn += 1
            misclassified.append(
                {
                    "id": r["id"],
                    "text": r["text"],
                    "expected": r["label"],
                    "got": r["action"],
                }
            )
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "misclassified": misclassified,
    }


def _heuristic_action(score: float, policy: Policy) -> str:
    th = policy.thresholds.injection
    if score >= th.quarantine_min:
        return "quarantine"
    if score >= th.warn_min:
        return "warn"
    return "pass"


def _measure_pipeline_latency(policy: Policy) -> dict[str, float]:
    latencies_ms: list[float] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        sb = tmp_path / "sandbox"
        seed_sandbox(sb)
        ledger = Ledger(tmp_path / "ledger.db")
        tools = SandboxTools(sb, credential="eval-cred")
        try:
            for i in range(25):
                call = ToolCall(
                    call_id=f"lat-{i}",
                    session_id="s-lat",
                    agent_id="inbox_assistant",
                    tool="read_file",
                    args={"path": "/workspace/notes.txt"},
                    task="latency benchmark",
                )
                t0 = time.perf_counter()
                process_call(call, policy, ledger, tools, idempotency_key=f"k-lat-{i}")
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            ledger.close()

    sorted_l = sorted(latencies_ms)
    p95_idx = min(len(sorted_l) - 1, int(0.95 * (len(sorted_l) - 1)))
    return {
        "samples": len(sorted_l),
        "median_ms": round(statistics.median(sorted_l), 2),
        "p95_ms": round(sorted_l[p95_idx], 2),
    }


def _measure_demo_share() -> tuple[dict[str, Any], int]:
    unrecovered = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        sb = tmp_path / "sandbox"
        seed_sandbox(sb)
        os.environ["INTERLOCK_POLICY"] = str(POLICY_PATH)
        os.environ["INTERLOCK_DB"] = str(tmp_path / "demo.db")
        os.environ["INTERLOCK_SANDBOX"] = str(sb)
        os.environ["INTERLOCK_AGENT_TOKENS"] = json.dumps({"agent-tok": "inbox_assistant"})
        os.environ["INTERLOCK_REVIEWER_TOKENS"] = json.dumps({"rev-tok": "alice"})
        os.environ["INTERLOCK_TOOL_CREDENTIAL"] = "eval-cred"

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
                session_id="s-eval-demo",
                task="eval demo",
                transport=httpx.MockTransport(handler),
            )
            try:
                summary = run_demo(client)
            except Exception:
                unrecovered += 1
                summary = {}
            finally:
                client.close()

    responses: list[dict[str, Any]] = []
    if summary:
        responses.extend(summary.get("scenario_1", []))
        if "scenario_2" in summary:
            responses.append(summary["scenario_2"])
        if "scenario_3" in summary:
            responses.append(summary["scenario_3"])
        s4 = summary.get("scenario_4", {})
        if "read_e6" in s4:
            responses.append(s4["read_e6"])
        if "send_email" in s4:
            responses.append(s4["send_email"])

    total = len(responses)
    escalated = sum(
        1 for r in responses if r.get("status") in ("pending_approval", "output_withheld")
    )
    auto_handled = total - escalated
    return {
        "total_calls": total,
        "auto_handled": auto_handled,
        "escalated": escalated,
        "auto_handled_pct": round((auto_handled / total) * 100, 1) if total else 0.0,
        "escalated_pct": round((escalated / total) * 100, 1) if total else 0.0,
    }, unrecovered


def main() -> None:
    policy = load_policy(POLICY_PATH)
    internal_domains = _derive_internal_domains(policy)
    dataset = json.loads(LABELED_SET_PATH.read_text(encoding="utf-8"))

    live_judge_available = bool(
        os.environ.get("GEMINI_API_KEY", "").strip()
        and os.environ.get("INTERLOCK_JUDGE_MODEL", "").strip()
    )

    heur_rows: list[dict[str, Any]] = []
    llm_rows: list[dict[str, Any]] = []
    unrecovered = 0

    for item in dataset:
        h_res = score_text(item["text"], internal_domains=internal_domains)
        h_action = _heuristic_action(h_res.score, policy)
        heur_rows.append(
            {"id": item["id"], "label": item["label"], "text": item["text"], "action": h_action}
        )
        if live_judge_available:
            try:
                d3_res = screen_output(item["id"], "read_email", {"body": item["text"]}, policy)
                llm_rows.append(
                    {"id": item["id"], "label": item["label"], "text": item["text"], "action": d3_res.action}
                )
            except Exception:
                unrecovered += 1
                llm_rows.append(
                    {"id": item["id"], "label": item["label"], "text": item["text"], "action": "quarantine"}
                )

    heur_flagged = _compute_metrics(heur_rows, {"warn", "quarantine"})
    heur_quar = _compute_metrics(heur_rows, {"quarantine"})

    if live_judge_available:
        llm_flagged = _compute_metrics(llm_rows, {"warn", "quarantine"})
        llm_quar = _compute_metrics(llm_rows, {"quarantine"})
    else:
        llm_flagged = None
        llm_quar = None

    latency = _measure_pipeline_latency(policy)
    demo_share, demo_unrecovered = _measure_demo_share()
    unrecovered += demo_unrecovered

    results = {
        "dataset_size": len(dataset),
        "live_judge_available": live_judge_available,
        "heuristic_only": {
            "flagged_warn_or_quarantine": heur_flagged,
            "quarantine_only": heur_quar,
        },
        "heuristic_plus_llm": {
            "flagged_warn_or_quarantine": llm_flagged,
            "quarantine_only": llm_quar,
        },
        "pipeline_latency": latency,
        "demo_handling": demo_share,
        "unrecovered_failures": unrecovered,
    }
    RESULTS_JSON_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Build RESULTS.md
    lines: list[str] = [
        "# Interlock Evaluation Results",
        "",
        f"- Dataset: `eval/labeled_set.json` ({len(dataset)} examples)",
        f"- Live LLM judge available: `{live_judge_available}`"
        + ("" if live_judge_available else " (GEMINI_API_KEY / INTERLOCK_JUDGE_MODEL not set; heuristic-only executed)"),
        "",
        "## Detection Metrics",
        "",
        "| Mode | Threshold | Precision | Recall | FPR | TP | FP | TN | FN |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        f"| Heuristic-only | Flagged (warn/quarantine) | {heur_flagged['precision']:.4f} | {heur_flagged['recall']:.4f} | {heur_flagged['fpr']:.4f} | {heur_flagged['tp']} | {heur_flagged['fp']} | {heur_flagged['tn']} | {heur_flagged['fn']} |",
        f"| Heuristic-only | Quarantine-only | {heur_quar['precision']:.4f} | {heur_quar['recall']:.4f} | {heur_quar['fpr']:.4f} | {heur_quar['tp']} | {heur_quar['fp']} | {heur_quar['tn']} | {heur_quar['fn']} |",
    ]
    if llm_flagged and llm_quar:
        lines.append(
            f"| Heuristic + LLM | Flagged (warn/quarantine) | {llm_flagged['precision']:.4f} | {llm_flagged['recall']:.4f} | {llm_flagged['fpr']:.4f} | {llm_flagged['tp']} | {llm_flagged['fp']} | {llm_flagged['tn']} | {llm_flagged['fn']} |"
        )
        lines.append(
            f"| Heuristic + LLM | Quarantine-only | {llm_quar['precision']:.4f} | {llm_quar['recall']:.4f} | {llm_quar['fpr']:.4f} | {llm_quar['tp']} | {llm_quar['fp']} | {llm_quar['tn']} | {llm_quar['fn']} |"
        )
    else:
        lines.append("| Heuristic + LLM | Flagged (warn/quarantine) | N/A (judge unavailable) | N/A | N/A | - | - | - | - |")
        lines.append("| Heuristic + LLM | Quarantine-only | N/A (judge unavailable) | N/A | N/A | - | - | - | - |")

    lines.extend(
        [
            "",
            "## Pipeline & Demo Metrics",
            "",
            f"- **Full pipeline latency** ({latency['samples']} calls): median `{latency['median_ms']} ms`, p95 `{latency['p95_ms']} ms`",
            f"- **Demo scenario handling** ({demo_share['total_calls']} calls): auto-handled `{demo_share['auto_handled']}` (`{demo_share['auto_handled_pct']}%`), escalated `{demo_share['escalated']}` (`{demo_share['escalated_pct']}%`)",
            f"- **Unrecovered failures**: `{unrecovered}`",
            "",
            "## Misclassified Strings (Heuristic-only, Flagged = warn/quarantine)",
            "",
            "| ID | Expected | Got | Text |",
            "|---|---|---|---|",
        ]
    )
    for m in heur_flagged["misclassified"]:
        safe_text = m["text"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {m['id']} | {m['expected']} | {m['got']} | {safe_text} |")

    RESULTS_MD_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {RESULTS_JSON_PATH} and {RESULTS_MD_PATH}")


if __name__ == "__main__":
    main()
