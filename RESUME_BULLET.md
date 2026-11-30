# Resume Bullets

> All numbers are heuristic-only (live-judge run: not measured — GEMINI_API_KEY not set during eval).

---

## ~40-word version

Built **Interlock**, a prompt-injection firewall for AI tool calls: 4-layer decision pipeline (policy, risk, routing, output screening), 231 tests, 35 ms median latency, heuristic-only precision 0.86 / recall 0.40 on 60-example eval set, human escalation queue, full ledger audit trail.

---

## ~60-word version

Built **Interlock**, an open-source firewall that sits between an AI agent and its tools, screening every tool call through a policy check, risk score, and routing decision, then scanning every tool output for prompt injection via lexical heuristics and an optional LLM judge (Gemini). Ships with a human escalation queue, append-only audit ledger, snapshot-based undo, and a Streamlit reviewer console. 231 tests, 35 ms median pipeline latency, heuristic-only precision 0.86 / recall 0.40 on a 60-example labeled set.
