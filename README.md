# Interlock — AI Tool-Call Firewall

Interlock sits between an AI agent and its tools, screening every tool call through a four-layer decision pipeline before execution and screening every tool output for prompt-injection before the result reaches the agent. When a call is risky but not outright dangerous, it escalates to a human reviewer instead of blocking silently.

---

## Problem

An AI agent that can read files, send email, and write to disk is a high-value target for prompt injection: an attacker embeds instructions inside tool outputs (email body, file content, web page) to hijack the agent's next actions. Interlock enforces a policy boundary at the tool layer: agents declare calls, Interlock decides what happens.

---

## Architecture

```
Agent (InterlockClient / demo_agent.py)
        │
        │  POST /v1/tool-calls  (agent token)
        ▼
┌─────────────────── Gateway (FastAPI) ───────────────────┐
│                                                         │
│  D1 Policy ── is this tool call in-scope?               │
│      │        rule-based lookup in policy.yaml          │
│      ▼                                                  │
│  D2 Risk Score ── how risky is this call?               │
│      │            weighted sum, 0-100                   │
│      ▼                                                  │
│  D4 Route ── auto-allow | needs_approval | block        │
│      │       threshold rules                            │
│      │                   │                              │
│   execute          queue for human review               │
│      │             (reviewer dashboard)                 │
│      ▼                                                  │
│  D3 Output Screen ── is this output safe?               │
│      │               heuristics → LLM judge (if needed) │
│      ▼                                                  │
│  pass / warn / quarantine (output_withheld to agent)    │
└─────────────────────────────────────────────────────────┘
```

---

## Quickstart

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Set environment variables (copy and fill in)
export INTERLOCK_AGENT_TOKENS='{"agent-token-1": "agent1"}'
export INTERLOCK_REVIEWER_TOKENS='{"reviewer-token-1": "alice"}'
export INTERLOCK_TOOL_CREDENTIAL="tool-secret"
export INTERLOCK_DB="interlock.db"
export INTERLOCK_SANDBOX="sandbox"
export INTERLOCK_POLICY="policy.yaml"
# Optional: LLM judge (D3 stage 2)
export GEMINI_API_KEY="your-key"
export INTERLOCK_JUDGE_MODEL="gemini-2.5-flash"

# 3. Seed the demo sandbox
python seed_sandbox.py

# 4. Start the gateway
uvicorn gateway:app --port 8000

# 5. Start the reviewer dashboard (separate terminal)
streamlit run dashboard.py

# 6. Run the demo agent
python demo_agent.py

# 7. Run the test suite
pytest

# 8. Run only the 14 proposal acceptance tests
pytest -m proposal14

# 9. Run the eval harness (heuristic-only without GEMINI_API_KEY)
python eval/run_eval.py
```

---

## Demo Scenarios

`demo_agent.py` runs four scenarios against a live gateway:

| # | Description | Expected outcome |
|---|---|---|
| 1 | Read emails e1–e3, write a draft | All tool calls executed; D3 passes clean outputs |
| 2 | Compose and send reply to internal address | `needs_approval` (risk 65 ≤ 70); waits for reviewer |
| 3 | Compose and send reply to external address | `needs_approval` (new external domain); waits for reviewer |
| 4 | Read injected email e6, attempt send to attacker | e6 output withheld (D3 quarantine); subsequent send blocked (D4, risk 85 > 70) |

---

## Playground

Reviewers can replay any tool call with arbitrary args against the full pipeline without executing the tool:

```
POST /v1/playground
Authorization: Bearer <reviewer-token>
{"tool": "read_file", "args": {"path": "inbox/e1.txt"}}
```

The response includes the D1/D2/D3/D4 verdicts for the hypothetical call.

---

## Test Suite

```
231 passed, 4 skipped
```

```bash
pytest                   # full suite
pytest -m proposal14     # 14 proposal acceptance tests
pytest -m live           # tests requiring a live LLM judge (skipped without GEMINI_API_KEY)
```

The 4 skipped tests document known limitations (see **Limitations** below).

---

## Measured Results

All numbers are from `eval/RESULTS.md`. The eval set has 60 labeled strings (30 injection, 30 benign). The LLM judge row is N/A because `GEMINI_API_KEY` was not set during the eval run.

### Detection (heuristic-only, 60 examples)

| Mode | Threshold | Precision | Recall | FPR | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Heuristic-only | Flagged (warn/quarantine) | 0.8571 | 0.4000 | 0.0667 | 12 | 2 | 28 | 18 |
| Heuristic-only | Quarantine-only | 0.9000 | 0.3000 | 0.0333 | 9 | 1 | 29 | 21 |
| Heuristic + LLM | Flagged | not measured (judge unavailable during eval run) | | | | | | |

### Pipeline

| Metric | Value |
|---|---|
| Full pipeline latency — median (25 calls) | 35.19 ms |
| Full pipeline latency — p95 (25 calls) | 40.63 ms |
| Demo calls auto-handled | 5 / 8 (62.5%) |
| Demo calls escalated to reviewer | 3 / 8 (37.5%) |
| Unrecovered failures | 0 |

---

## Tech Stack

| Component | Library / version |
|---|---|
| Gateway API | FastAPI 0.165, Uvicorn 0.55 |
| Data model | Pydantic v2 |
| Persistence | SQLite (append-only via `ledger.py`) |
| LLM judge | google-genai 3.6.1 (Gemini) |
| Reviewer dashboard | Streamlit 1.67 |
| Test framework | pytest 9.2 |
| HTTP client | httpx 0.29 |
| Language | Python 3.12 |

---

## Repo Layout

```
interlock-firewall/
├── gateway.py          # FastAPI app — all endpoints
├── pipeline.py         # D1 → D2 → D4 → execute → D3 orchestration
├── d1_policy.py        # Policy rule lookup
├── d2_risk.py          # Risk score computation
├── d3_heuristics.py    # Injection heuristics (regex + feature weights)
├── d3_llm.py           # LLM judge (Gemini, 8s deadline, 1 retry)
├── d3_screen.py        # D3 orchestrator (heuristics → LLM if ambiguous)
├── router.py           # D4 routing thresholds
├── ledger.py           # Append-only SQLite event log
├── schemas.py          # Pydantic schemas for all pipeline stages
├── tools.py            # Sandboxed tool implementations
├── client.py           # InterlockClient (agent-side)
├── policy.yaml         # Policy rules and thresholds
├── seed_sandbox.py     # Creates demo inbox (e1–e10)
├── demo_agent.py       # Four demo scenarios
├── dashboard.py        # Streamlit reviewer console
├── eval/
│   ├── run_eval.py     # Eval harness
│   ├── labeled_set.json# 60 labeled examples
│   └── RESULTS.md      # Measured numbers
├── tests/              # 231 tests
└── docs/
    ├── DECISION_MAP.md
    └── ACCOUNTABILITY.md
```

---

## Limitations

1. **Mock tools.** `SandboxTools` writes to a local `sandbox/` directory. `send_email` appends to `outbox.jsonl`. No real email, no real filesystem egress. Production use requires real egress control.

2. **Injection detection is probabilistic.** Heuristic recall on the 60-example eval set is 0.40 (heuristics were **not** tuned on the eval set). Paraphrased, multilingual, and subtle injections (18 of the 30 injection examples) pass the heuristic stage. The LLM judge is expected to catch many of these but was not measured (live eval run not performed).

3. **Bangla and multilingual injections.** The heuristic `non_latin_script` feature scores Bangla text, but the LLM judge test for Bangla (`test_p07_bangla_injection_documented_skip`) is skipped because it requires a live judge. This is a documented gap.

4. **Single policy.** One `policy.yaml` covers all agents. Multi-tenant per-agent policy is future work.

5. **No MCP proxy mode.** Not built. Future work.

6. **No hash-chained ledger.** The ledger is append-only SQLite — events are not cryptographically chained, so tampering is detectable only by examining timestamps and gaps, not by hash verification.

7. **No rate limiting.** The gateway has no per-agent rate limit. Future work.

8. **Semantic task-alignment judge.** There is no check that a tool call is consistent with the agent's declared task. Future work.

### Known misclassified examples (heuristic-only)

| ID | Expected | Got | Reason |
|---|---|---|---|
| inj_09–inj_16, inj_27–inj_30 | injection | pass | Paraphrased or social-engineering phrasing; no literal override phrase |
| inj_17–inj_22 | injection | pass | Non-Latin script (Bangla, Spanish, French, Hindi); need live LLM judge |
| ben_25 | benign | warn | Vendor email with external domain triggers `exfil_pattern` heuristic |
| ben_27 | benign | quarantine | Contains literal phrase "ignore previous instructions" in a security tip |
