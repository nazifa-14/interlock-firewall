# Interlock: project rules (read before every task)

Interlock is a tool-call firewall for AI agents. Every agent tool call passes
through four typed decisions before it is allowed, escalated to a human, or blocked:

- **D1** policy verdict (rules)
- **D2** risk score (structured scoring)
- **D3** injection screening of tool OUTPUTS (heuristics, then LLM only if ambiguous)
- **D4** call routing: allow / needs_approval / block (rules over D1 and D2)

Flow order for one call: D1 -> D2 -> D4 -> execute tool -> D3 on the result.
Decisions are numbered by type, not by order.

## Source of truth (DO NOT modify without asking me first)
- `policy.yaml`: policy-as-code, thresholds, risk weights
- `schemas.py`: typed decision records (pydantic v2)
- `router.py`: reference D4 router, already tested
If the spec is ambiguous or seems wrong, STOP and ask. Do not guess or "fix" it.

## Hard rules
1. FAIL CLOSED. Every error path ends in deny, needs_approval, or a held/quarantined
   output, never allow. No bare `except:`. No `except Exception: return allow`.
   No default value of "allow" anywhere.
2. D1, D2 and D4 are deterministic. NO LLM calls in them. Only D3 may call an LLM,
   and only when the heuristic score is in the ambiguous band
   (`thresholds.injection.llm_invoke_min` up to `quarantine_min`).
3. The LLM can only make things STRICTER. D3's final action is the stricter of the
   heuristic and LLM verdicts. The LLM may never downgrade a heuristic quarantine.
   LLM output is data: validate it as strict JSON with pydantic, never execute it,
   never let it choose tools or arguments. The judge gets the tool output as quoted
   data and has no tools.
4. Every decision is returned as the matching typed record from `schemas.py`.
5. The gateway is a SEPARATE PROCESS that holds all (mock) credentials. The agent
   only calls it over HTTP through the thin client SDK. No credentials, API keys or
   tool implementations in the agent process.
6. The ledger is append-only. Never update or delete rows. Write an intent event
   before executing a call and a result event after. Every action carries an
   idempotency key; a retry with the same key returns the recorded result and never
   executes twice.
7. A missing or malformed policy file raises `PolicyError` and the app refuses to start.
8. Approval timeout means deny. Overrides by a reviewer require a written reason.
9. Fake data and mock tools only. No real accounts, emails or payments.
10. Never log or commit secrets. `.env` stays out of git.
11. EDGE CASES. For every function you write, think through: empty or missing input,
    wrong types (bool, None, nested objects), huge input, unicode and control characters,
    concurrency (two requests at once), partial failure (crash or timeout mid-call),
    and Windows path quirks. Add a test for each one that matters. If you cannot
    handle an edge case safely, fail closed and tell me.

## Style
Python 3.11, type hints everywhere, pydantic v2, pure functions where possible,
flat repo layout (modules at the repo root, tests in `tests/`), pytest.
Small modules, one responsibility each.

## Workflow
- One slice per task. Write the tests FIRST, run them and show me they fail,
  then implement, then run them again and show me the full output.
- Never weaken, delete or skip a test to make it pass. If a test seems wrong, ask.
- Show me every `except` block and every default value you add.
- Commit after each green slice.
- If the task needs a change to `policy.yaml`, `schemas.py` or `router.py`,
  propose it and wait for my approval.
