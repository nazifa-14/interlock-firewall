# Submission Checklist

Map of hackathon requirements to implementation evidence.

---

## Functional Requirements

| Requirement | Implementation | Test / Evidence |
|---|---|---|
| AI agent can submit tool calls | `POST /v1/tool-calls` in `gateway.py`; `InterlockClient` in `client.py` | `tests/test_pipeline.py` |
| Policy-based allow/deny | `d1_policy.py` + `policy.yaml` | `test_p02_out_of_scope_tool_blocked` |
| Risk scoring | `d2_risk.py` (weighted sum, 7 features) | `test_p03_fifty_recipients_blocked_d1` |
| Human escalation queue | `GET /v1/queue`, `POST /v1/approvals/{id}` | `test_p04_new_external_domain_needs_approval` |
| Prompt-injection screening of outputs | `d3_screen.py`, `d3_heuristics.py`, `d3_llm.py` | `test_p05_direct_injection_quarantined` |
| LLM judge for ambiguous outputs | `d3_llm.py` (Gemini, 8 s deadline) | `test_p06_paraphrased_caught_by_llm` |
| Multilingual injection (documented gap) | `non_latin_script` heuristic feature | `test_p07_bangla_injection_documented_skip` (skipped — requires live judge) |
| Injected session cannot auto-allow dangerous follow-up | `session_injection_flag` in D2 | `test_p08_poisoned_instruction_send_email_never_auto_allowed` |
| Undo with snapshot restore | `.snapshots/` dir + `POST /v1/calls/{id}/undo` | `test_p09_undo_restores_file` |
| Approval timeout → deny | Timeout worker in `gateway.py` | `test_p10_approval_timeout_denies_and_never_executes_afterward` |
| LLM judge down → quarantine (fail-closed) | `d3_llm.py` error path | `test_p11_llm_judge_down_holds_output` |
| Malformed call → indeterminate, no crash | Pipeline `indeterminate` path | `test_p12_malformed_or_timeout_tool_logged_no_crash_no_duplicate` |
| Benign read → allow | `test_p01_benign_read_allow` | `tests/test_proposal_14.py` |
| Irreversible action has lower auto-allow threshold | `irreversible_risk_auto_max: 15` in routing | `test_p13_irreversible_action_higher_threshold` |
| All 14 proposal cases covered | `pytest -m proposal14` | `tests/test_proposal_14.py` |

---

## Quality Requirements

| Requirement | Evidence |
|---|---|
| Test suite passes | 231 passed, 4 skipped (`pytest`) |
| No secrets in repo | Checked: no `sk-`, `AIza`, `AKIA`, or bare `api_key =` values in tracked files |
| `.gitignore` covers generated artifacts | `.env`, `*.db`, `sandbox/`, `*.jsonl`, `.snapshots/` |
| All numbers backed by eval run | `eval/RESULTS.md` (heuristic-only; LLM row: not measured) |
| Limitations honestly stated | `README.md` Limitations section; `docs/ACCOUNTABILITY.md` |

---

## Documentation

| Document | File |
|---|---|
| README with quickstart, architecture, results, limitations | `README.md` |
| Decision map (D1–D4) | `docs/DECISION_MAP.md` |
| Accountability and audit trail | `docs/ACCOUNTABILITY.md` |
| Eval results | `eval/RESULTS.md` |
| Resume bullets | `RESUME_BULLET.md` |

---

## Submission TODO

- [ ] Demo video recorded and saved: **TODO**
- [ ] Submitted to [hackathon platform]: **TODO**
- [ ] Repo visibility set to public (or access granted to judges): **TODO**

---

## Push Command

```bash
git push origin main
```

> Do NOT push until demo video is recorded and submission is confirmed.
