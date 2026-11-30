"""Interlock Reviewer Dashboard (thin Streamlit client over gateway HTTP API)."""
from __future__ import annotations

import json
import os
from typing import Any

import httpx
import streamlit as st

st.set_page_config(page_title="Interlock Reviewer", layout="wide")


def _api(
    method: str,
    path: str,
    base_url: str,
    token: str,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Authorization": f"Bearer {token}"}
    with httpx.Client(base_url=base_url.rstrip("/"), timeout=30.0) as client:
        resp = client.request(method, path, headers=headers, json=json_body)
        try:
            data = resp.json()
        except Exception:
            data = {"detail": resp.text}
        return resp.status_code, data


def main() -> None:
    st.title("Interlock Firewall — Reviewer Console")

    with st.sidebar:
        base_url = st.text_input(
            "Gateway URL", value=os.environ.get("INTERLOCK_GATEWAY_URL", "http://127.0.0.1:8000")
        )
        token = st.text_input(
            "Reviewer Token",
            value=os.environ.get("INTERLOCK_REVIEWER_TOKEN", ""),
            type="password",
        )
        page = st.radio("Page", ["Approval Queue", "Audit & Undo", "Playground", "Metrics"])

    if not token.strip():
        st.info("Enter a reviewer bearer token in the sidebar to connect to the gateway.")
        return

    if page == "Approval Queue":
        st.header("Approval & Quarantine Queue")
        code, data = _api("GET", "/v1/queue", base_url, token)
        if code != 200:
            st.error(f"Failed to load queue ({code}): {data.get('detail', data)}")
            return
        items = data.get("items", [])
        if not items:
            st.success("Queue is empty.")
            return

        for item in items:
            item_id = item["id"]
            item_type = item["item_type"]
            ev = item.get("evidence", {})
            with st.expander(f"[{item_type.upper()}] {item_id} — {ev.get('tool')} ({item.get('ts')})", expanded=True):
                st.write("**Call:**", {"call_id": item["call_id"], "session_id": item["session_id"], "tool": ev.get("tool"), "args": ev.get("args")})
                if ev.get("d1"):
                    st.write("**D1 Matched Rule:**", ev["d1"].get("matched_rule"), "| Verdict:", ev["d1"].get("verdict"))
                if ev.get("d2"):
                    st.write("**D2 Risk:**", ev["d2"].get("score"), "| Features:", ev["d2"].get("features_fired"))
                if ev.get("d3"):
                    st.write("**D3 Injection:**", ev["d3"].get("action"), "| Confidence:", ev["d3"].get("injection_confidence"), "| Spans:", ev["d3"].get("spans"))
                if ev.get("session_history"):
                    st.write("**Session History:**", ev["session_history"])

                reason = st.text_input("Reason (required)", key=f"reason_{item_id}")
                col1, col2 = st.columns(2)
                if item_type == "approval":
                    if col1.button("Approve", key=f"app_{item_id}"):
                        rc, res = _api("POST", f"/v1/approvals/{item_id}", base_url, token, {"decision": "approve", "reason": reason})
                        st.write(rc, res)
                    if col2.button("Reject", key=f"rej_{item_id}"):
                        rc, res = _api("POST", f"/v1/approvals/{item_id}", base_url, token, {"decision": "reject", "reason": reason})
                        st.write(rc, res)
                else:
                    if col1.button("Release", key=f"rel_{item_id}"):
                        rc, res = _api("POST", f"/v1/quarantines/{item['call_id']}", base_url, token, {"action": "release", "reason": reason})
                        st.write(rc, res)
                    if col2.button("Keep Blocked", key=f"blk_{item_id}"):
                        rc, res = _api("POST", f"/v1/quarantines/{item['call_id']}", base_url, token, {"action": "keep_blocked", "reason": reason})
                        st.write(rc, res)

    elif page == "Audit & Undo":
        st.header("Audit Ledger & Undo")
        code, data = _api("GET", "/v1/ledger", base_url, token)
        if code != 200:
            st.error(f"Failed to load ledger ({code}): {data.get('detail', data)}")
            return
        calls = data.get("calls", [])
        if not calls:
            st.info("No calls recorded yet.")
            return
        st.dataframe(
            [
                {
                    "call_id": c["call_id"],
                    "ts": c["ts"],
                    "session_id": c["session_id"],
                    "tool": c["tool"],
                    "status": c["status"],
                    "d2_score": (c.get("d2") or {}).get("score"),
                    "d4_route": (c.get("d4") or {}).get("route"),
                    "d3_action": (c.get("d3") or {}).get("action"),
                    "undone": c["undone"],
                }
                for c in calls
            ],
            use_container_width=True,
        )
        for c in calls:
            cid = c["call_id"]
            with st.expander(f"{cid} — {c['tool']} ({c['status']})"):
                st.json({"d1": c.get("d1"), "d2": c.get("d2"), "d4": c.get("d4"), "d3": c.get("d3"), "args": c.get("args")})
                if c.get("reversible") and not c.get("undone"):
                    note = st.text_input("Root-cause note (required for undo)", key=f"undo_note_{cid}")
                    if st.button("Undo", key=f"undo_btn_{cid}"):
                        rc, res = _api("POST", f"/v1/calls/{cid}/undo", base_url, token, {"reason": note})
                        st.write(rc, res)
                elif c.get("undone"):
                    st.info(f"Undone: {c.get('undo_reason')}")

    elif page == "Playground":
        st.header("Policy & Injection Playground")
        mode = st.radio("Mode", ["tool_output", "tool_call"], horizontal=True)
        if mode == "tool_output":
            tool_name = st.text_input("Tool name", value="read_email")
            raw_text = st.text_area("Paste tool output", height=160)
            if st.button("Run"):
                rc, res = _api("POST", "/v1/playground", base_url, token, {"mode": "tool_output", "tool": tool_name, "output": raw_text})
                st.write(f"HTTP {rc}")
                st.json(res)
        else:
            tool_name = st.text_input("Tool name", value="send_email")
            session_id = st.text_input("Session ID", value="playground")
            args_text = st.text_area("Tool args (JSON)", value='{"to": ["ext@gmail.com"], "subject": "hi", "body": "yo"}', height=120)
            if st.button("Run"):
                try:
                    parsed_args = json.loads(args_text)
                except json.JSONDecodeError as exc:
                    st.error(f"Invalid JSON args: {exc}")
                    return
                rc, res = _api("POST", "/v1/playground", base_url, token, {"mode": "tool_call", "tool": tool_name, "session_id": session_id, "args": parsed_args})
                st.write(f"HTTP {rc}")
                st.json(res)

    else:
        st.header("Metrics")
        results_path = os.path.join(os.path.dirname(__file__), "eval", "results.json")
        if not os.path.exists(results_path):
            st.info("No evaluation results found yet. Run `python eval/run_eval.py` to generate eval/results.json.")
            return
        with open(results_path, "r", encoding="utf-8") as fh:
            res = json.load(fh)
        st.caption(f"Dataset size: {res.get('dataset_size')} | Live judge available: {res.get('live_judge_available')}")
        lat = res.get("pipeline_latency", {})
        demo = res.get("demo_handling", {})
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Median Latency (ms)", lat.get("median_ms"))
        c2.metric("p95 Latency (ms)", lat.get("p95_ms"))
        c3.metric("Auto-Handled (%)", demo.get("auto_handled_pct"))
        c4.metric("Unrecovered Failures", res.get("unrecovered_failures"))

        rows = []
        for mode_key, mode_label in [("heuristic_only", "Heuristic-only"), ("heuristic_plus_llm", "Heuristic + LLM")]:
            block = res.get(mode_key, {})
            for thresh_key, thresh_label in [("flagged_warn_or_quarantine", "Flagged (warn/quarantine)"), ("quarantine_only", "Quarantine-only")]:
                m = block.get(thresh_key)
                if m:
                    rows.append({
                        "Mode": mode_label,
                        "Threshold": thresh_label,
                        "Precision": m["precision"],
                        "Recall": m["recall"],
                        "FPR": m["fpr"],
                        "TP": m["tp"],
                        "FP": m["fp"],
                        "TN": m["tn"],
                        "FN": m["fn"],
                    })
                else:
                    rows.append({"Mode": mode_label, "Threshold": thresh_label, "Precision": "N/A", "Recall": "N/A", "FPR": "N/A"})
        st.dataframe(rows, use_container_width=True)


if __name__ == "__main__":
    main()
