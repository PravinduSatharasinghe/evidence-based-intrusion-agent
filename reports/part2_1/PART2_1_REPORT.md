# Part 2.1: Agent harness configuration

Status: the harness is built and tested with stand-ins. The real tools are described in the
[Part 2.2 report](../part2_2/PART2_2_REPORT.md).

Part 2.3 runs with the real LLM changed some details. The values below are the current ones. The reply grammar
and the reasons for each change are in the [Part 2.3 report](../part2_3/PART2_3_REPORT.md), section 5.

## 1. Investigation objective

> Decide whether one recorded network flow is benign, an attack, or cannot be decided, and justify the
> decision with evidence returned by tools in this investigation.

## 2. Architecture

One agent and one loop, in the style of ReAct: the LLM states a reason, chooses an action, and sees the
result before choosing again. The harness is a small custom one, because it needs few parts, every rule can be
explained, and nothing hidden adds tokens.

```mermaid
flowchart LR
    A[Case ID] --> H[Harness]
    H -- messages + allowed actions --> L[Local LLM]
    L -- reason, action, arguments --> C{Valid and<br/>within limits?}
    C -- no --> R[Rejection sent back]
    R --> H
    C -- tool --> T[Tool runs]
    T -- result or failure --> S[State: steps, evidence IDs,<br/>issues, budgets]
    S --> H
    C -- finish --> F{Required tools done?<br/>Conflicts settled?}
    F -- no --> R
    F -- yes --> O[Final assessment]
    H -- budget exhausted --> O
```

| Who decides | What |
|---|---|
| LLM | Tool order, arguments, follow-up calls, and the final assessment |
| Harness | Whether a request is valid, when limits are reached, and whether finishing is allowed |

| File | Contents |
|---|---|
| `src/agent/schemas.py` | Tool descriptions, input/output schemas, final-assessment format |
| `src/agent/prompts.py` | Objective and system prompt |
| `src/agent/harness.py` | Loop, limits, conflict rules, failure handling |
| `tests/test_harness.py` | Tests with a scripted LLM and stand-in tools |

## 3. Tools and schemas

| Tool | Input | Output |
|---|---|---|
| `inspect_traffic` | `case_id`, `focus` (overview, volume, timing, connection, http) | Record IDs, observed values, benign comparison, number of unusual values |
| `run_detector` | `case_id` | Predicted class, class scores, model ID |
| `explain_prediction` | `case_id`, `target_class` (optional), `top_k` (3–10) | Target class, method, output scale, feature values, contributions and their effect in words, starting value and total |
| `retrieve_knowledge` | `query` (up to 100 characters), `top_k` (1–3) | Passages with passage ID, title, URL or reference, and search score |

All four are required. `focus`, `target_class` and `query` give the agent meaningful follow-up calls.

Each reply is one JSON object: `{"reason": ..., "action": ..., "arguments": ...}`. Inputs and outputs are both
checked against their schemas. The LLM is offered only the replies the harness would accept at that step: tools
that are unavailable or out of budget are removed, and so are repeats and finishing too early.

## 4. Final-assessment format

| Field | Rule |
|---|---|
| `case_id` | Must match the case under investigation |
| `key_findings` | Up to 3, each with evidence IDs. Required for benign and attack |
| `justification` | Up to 500 characters |
| `decision` | benign, attack or insufficient_evidence |
| `suspected_class` | bruteforce, dos, web or other. Required for attack, null for benign |
| `severity` | none, low, medium, high or undetermined. Low to high for attack, none for benign |
| `certainty` | low, medium or high. Kept separate from the detector score. Low means insufficient_evidence |
| `source_citations` | Up to 3, each a passage ID and an evidence ID |
| `alternative_explanations` | One or two |
| `limitations` | One or two |
| `recommended_response` | Up to 200 characters |

The fields are written in this order, so the decision follows the findings and the justification.

`other` lets the agent report an attack that the detector has no class for.

**Changed in Part 3.2:** `key_findings` is replaced by `observed_behaviour` (inspect_traffic values) and
`model_evidence` (the explanation). Each source citation now carries a `link` that ties the passage to the flow.
The justification is limited to 400 characters and source citations to 2. The format is described in
`reports/part3_2/PART3_2_REPORT.md`.

## 5. Weak or conflicting evidence

The harness adds a note to the tool result when one of these rules applies. The thresholds were set on
validation data, not on the test set.

| Rule | Validation evidence (2,141 cases) |
|---|---|
| Top detector score below 0.95 | Flags 2.8% of cases, including 15 of the 16 detector errors |
| Detector says attack, but no value is unusual for benign traffic | 302 of 1,116 attack predictions, including 11 of 15 false alarms |
| Detector says benign, but two or more values are unusual | 63 of 1,025 benign predictions, none wrong. Kept for attacks the detector never learned |

"Unusual" here means outside the 1st–99th percentile, or a category seen in under 1% of benign training traffic.
The Part 2.2 tool uses the same definition and reproduces these figures.

While a note is unsettled, the harness refuses a benign or attack decision until the agent makes one more
successful call to a tool it has already used, or decides `insufficient_evidence`. The agent chooses which.

**Example case (scripted test):** the detector says DoS with a score of 0.99, but nothing is unusual. An attempt
to finish is refused. The agent then either inspects the connection fields, or finishes with
`insufficient_evidence`. Both paths are tested. Real cases with the LLM are in Part 2.3.

## 6. Limits

| Limit | Value | Reason |
|---|---|---|
| Tool calls | 8 | Four required plus up to four follow-ups or retries |
| LLM calls | 14 | Eight tool steps, a finish, and room for rejected replies |
| LLM tokens, prompt and reply, all calls | 40,000 | Highest measured: 18,487 |
| Tokens per reply | 1,900 | The longest valid final assessment fits, even at 2 characters per token. 1,600 until Part 3.2 enlarged the assessment |
| Duration | 900 s | The LLM runs on this laptop's CPU. Highest measured with the selected model: 279 s |
| One tool call | 30 s | |
| Attempts per identical call | 2 | One retry |
| Rejected replies | 4 | |

These values were confirmed with the real LLM in Part 2.3.

## 7. Behaviour when something goes wrong

| Event | Behaviour |
|---|---|
| Tool error, timeout or malformed result | Recorded as a failed step without an evidence ID. The agent may retry once |
| Tool fails twice with no success | Marked unavailable. The agent must continue without it, and the investigation ends as **incomplete** |
| LLM server error | One retry, then incomplete |
| Unknown case ID | Refused before any LLM call |
| Invalid JSON, unknown tool, bad argument or another case's ID | Nothing runs. The reason is sent back and counts as a rejection |
| Repeat of a successful call | Refused, with a pointer to the earlier evidence |
| Finishing before all required tools succeed | Refused, with the missing tools named |
| Budget nearly exhausted | Tools are withdrawn and the agent is asked to conclude |
| Budget exhausted | The harness writes an `insufficient_evidence` assessment, marked as its own and incomplete |

## 8. Review

- 25 tests passed at the end of Part 2.1, covering normal use, conflicts, tool failures, invalid inputs and every
  budget. With the tool tests and the Part 2.3 additions there are now 44, and all pass.
- To check the tests themselves, 15 safeguards were broken one at a time in a copy. The tests caught all 15.

Run them with:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## 9. Limitations

- The tests show that the harness behaves correctly, not that an LLM investigates well.
- The harness checks that a follow-up happened, not that it was relevant. The recorded reason allows a review.
- A timed-out tool is abandoned, not killed, because Python cannot stop a running thread.
- Before each LLM call the token cost is estimated at three characters per token. Actual counts are used after.
- Cited evidence IDs, the saved trace and its validator were added in Part 3.1. The readable report is Part 3.3.
