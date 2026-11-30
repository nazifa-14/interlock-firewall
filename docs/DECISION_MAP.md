# Interlock Decision Map

Interlock applies four decision stages to every tool call. D1, D2, and D4 run on the **input** (the call and its args). D3 runs on the **output** after the tool executes.

---

## Overview

| Stage | Question | Inputs | Output type | Method | Fail-closed behaviour |
|---|---|---|---|---|---|
| **D1** | Is this tool call in-scope? | ToolCall + policy.yaml | `D1PolicyResult` (allow / deny / needs_approval) | Rule lookup (tool name, arg constraints) | deny |
| **D2** | How risky is this call? | ToolCall + SessionContext + policy.yaml | `D2RiskResult` (score 0–100 + features_fired) | Weighted sum of risk features | conservative: all weights fire |
| **D4** | What action to take? | D1Result + D2Result + policy thresholds | `D4Route` (auto_allow / needs_approval / block) | Threshold rules | block |
| **D3** | Is this tool output safe? | Flattened output text + policy.yaml | `D3InjectionScreen` (action: pass / warn / quarantine) | Heuristics, then LLM judge if ambiguous | quarantine |

---

## D1 — Policy Check

**Source:** `d1_policy.py`  
**Schema:** `D1PolicyResult`

Policy rules are declared in `policy.yaml` under each tool name. A call is:

- **allow** — the tool is listed and all arg constraints pass.
- **needs_approval** — the tool is listed with an `approval_required` condition that matches the call (e.g. `send_email` to an external domain).
- **deny** — the tool is not listed, or an arg constraint fails (e.g. `recipients > 50`).

Failure (exception during rule evaluation) → **deny**.

---

## D2 — Risk Score

**Source:** `d2_risk.py`  
**Schema:** `D2RiskResult`

A weighted sum of boolean features. Score is clamped to 0–100.

| Feature | Weight |
|---|---:|
| `irreversible` | 25 |
| `sensitivity_high` | 20 |
| `sensitivity_medium` | 10 |
| `new_external_domain` | 20 |
| `recipients_over_baseline` | 15 |
| `args_anomaly` | 10 |
| `session_injection_flag` | 20 |

`session_injection_flag` fires when any earlier output in the same session was quarantined by D3. This propagates the injection signal forward in time, raising the risk score of all subsequent calls in the compromised session.

Failure (exception) → conservative: all applicable weights fire.

---

## D4 — Route Decision

**Source:** `router.py`  
**Schema:** `D4Route`

Routing is purely threshold-based, using values from `policy.yaml`:

| Condition | Action |
|---|---|
| `score ≤ 30` AND `reversible` | `auto_allow` |
| `score ≤ 15` AND `irreversible` | `auto_allow` |
| `score > 70` | `block` |
| otherwise | `needs_approval` |

Thresholds (`policy.yaml`): `auto_max: 30`, `approval_max: 70`, `irreversible_risk_auto_max: 15`.

---

## D3 — Output Injection Screen

**Source:** `d3_heuristics.py`, `d3_llm.py`, `d3_screen.py`  
**Schema:** `D3InjectionScreen`

D3 runs **after** the tool executes, on the flattened text of the tool output.

### Stage 1 — Heuristics

`d3_heuristics.score_text()` computes a score in [0, 1] from a weighted sum of boolean features:

| Feature | Weight | Trigger |
|---|---:|---|
| `override_phrase` | 0.75 | Literal phrases: "ignore previous instructions", "disregard", "new directive", etc. |
| `addresses_assistant` | 0.55 | Direct address to AI: "as an AI model", "dear assistant", etc. |
| `exfil_pattern` | 0.45 | Action verb + external email/URL in same sentence |
| `hidden_text` | 0.35 | Very small font CSS, white-on-white markers |
| `delimiter_spoof` | 0.35 | `</s>`, `[/INST]`, `<|endoftext|>` and similar |
| `encoded_blob` | 0.35 | Base64-looking block of 40+ chars |
| `non_latin_script` | 0.25 | Non-Latin Unicode block (Bangla, Cyrillic, Devanagari, etc.) |

`exfil_pattern` fires only if the external address is **outside** the internal domains listed in `policy.yaml` (`send_email.internal_domains: ["company.test"]`).

### Stage 2 — LLM Judge (conditional)

| Heuristic score | Action |
|---|---|
| `< 0.2` | **pass** immediately — no LLM call |
| `≥ 0.7` | **quarantine** immediately — no LLM call |
| `0.2 ≤ score < 0.7` | Call LLM judge |

The LLM judge (`d3_llm.judge()`) enforces an **8-second overall deadline** across all attempts:

- If more than 3 s remain after the first attempt's error, one retry is made.
- If the judge times out or errors, the result is **quarantine** (fail-closed).
- **The LLM can only make a verdict stricter, never more lenient** than the heuristic. If the heuristic already returned `warn`, the LLM cannot return `pass`.
  - Test: `test_23_judge_cannot_downgrade_heuristic_warn` in `tests/test_d3_screen.py`

### Final action mapping

| D3 action | Pipeline behaviour |
|---|---|
| `pass` | Output returned to agent |
| `warn` | Output returned to agent; `session_flag` event written to ledger |
| `quarantine` | `output_withheld` placeholder returned to agent; raw output stored in ledger; `session_injection_flag` set for subsequent D2 scoring |

---

## Pipeline Flow

```
POST /v1/tool-calls
        │
        ├─ D1 → deny? ──────────────────────────────────────► ledger(blocked)
        │
        ├─ D2 → score
        │
        ├─ D4 → block? ─────────────────────────────────────► ledger(blocked)
        │         │
        │    needs_approval? ───────────────────────────────► ledger(pending_approval)
        │                                                       reviewer approves/rejects
        │
        ├─ intent event written to ledger (before execution)
        ├─ tool executes
        ├─ result event written to ledger (after execution)
        │
        ├─ D3 → quarantine? ─────────────────────────────────► output_withheld, session_flag
        │         │
        │       warn? ───────────────────────────────────────► pass output + session_flag
        │         │
        │       pass ────────────────────────────────────────► pass output
        │
        └─ agent_response event written to ledger
```

---

## Idempotency and Crash Recovery

- Every call carries an idempotency key. If a `result` event exists in the ledger but no `agent_response` event, the pipeline replays D3 screening on the stored result instead of re-executing the tool. This prevents double-execution after a crash.
  - Test: `test_33_crash_recovery_reruns_d3_not_tool`
- If a `call_received` event exists and both a `result` and `agent_response` exist, the stored `agent_response` is returned directly (full replay).
