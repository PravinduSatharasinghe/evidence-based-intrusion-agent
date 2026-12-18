# Part 3.1: Evidence of tool execution

Status: every investigation now writes a JSONL execution trace while it runs. A validator checks the trace on
its own, and one command runs or reruns an investigation. All of it was tested on a real case with Granite 4.2 3B.

## 1. How the trace is made

The harness passes each event to a recorder **at the moment it happens**. The recorder writes the event as one
JSON line and flushes the file at once, so if a run crashes or the laptop sleeps, everything up to that point is
kept. The trace is written by the harness code, never by the LLM. The LLM's own text appears in the trace only
as the replies it gave.

File: `traces/<case_id>_<investigation_id>.jsonl`. Code: `src/agent/harness.py` (the events),
`src/agent/trace.py` (the recorder).

| Event | When | Main fields |
|---|---|---|
| `investigation_started` | Before the first LLM call | Case ID, limits, required tools, system prompt, opening message, environment (below) |
| `llm_call` | After each LLM request | LLM call ID, start time, duration, status, actions offered, prompt and reply tokens, prompt tokens reused from the server cache, reply text or error |
| `tool_call` | After each tool call | Call ID, LLM call that asked for it, tool, arguments, the agent's reason, start time, duration, status, evidence ID, full result, result SHA-256, error, `cached`, `origin` |
| `evidence_note` | When a weak or conflicting evidence rule fires | The call it follows, kind, text |
| `reply_rejected` | When a reply is refused | LLM call ID, reason |
| `harness_note` | When the budget is nearly spent | Text sent to the agent |
| `message_to_agent` | After each step | The exact text the agent received |
| `investigation_finished` | At the end | Status, stop reason, who wrote the assessment, the full final assessment, totals |

Every event also carries the investigation ID and the time it was written, in UTC. `started` is when a call
began, and `time` is when the line was written.

**Environment, recorded in the first event:**
- Model name, Hugging Face repository and revision, licence, quantisation and file hash, from
  `configs/models.json`.
- Runtime version, generation settings, and the weights file name and size.
- The case file used (held-out or validation).
- The Python version.
- A SHA-256 over all source code and the model configuration.
- SHA-256 of the detector, the benign reference, the knowledge passages and the case file.

These show which code, model and data produced the trace.

**Example: one line from the real trace, wrapped for reading:**

```json
{"investigation_id": "INV-3277e8d5db89", "event": "tool_call", "time": "2026-12-15T17:02:38.376+00:00",
 "call_id": "CALL-ba289b69", "llm_call_id": "LLM-76c8830e", "tool": "run_detector",
 "arguments": {"case_id": "FLOW-09206"}, "reason": "We have initial observations from inspect_traffic ...",
 "started": "2026-12-15T17:02:38.131+00:00", "duration_s": 0.234, "status": "ok", "evidence_id": "E2",
 "result": {"predicted_class": "dos", "class_scores": {"benign": 0.0, "bruteforce": 0.0001, "dos": 0.9993,
            "web": 0.0006}, "model_id": "netslab-ids-logistic_regression-v2-c73218a9"},
 "result_sha256": "7b71b926...", "error": null, "cached": false, "origin": "executed"}
```

## 2. Evidence IDs

**How IDs are assigned:**
- Each successful tool call gets the next evidence ID (E1, E2, …) when its result arrives. The result is stored in
  full in the same line.
- An ID can stand for traffic observations (`inspect_traffic`), a prediction (`run_detector`), an explanation
  (`explain_prediction`) or retrieved passages (`retrieve_knowledge`).
- Each passage has its own passage ID, and a source citation names both the passage ID and the evidence ID of the
  search that returned it.
- Failed calls stay in the trace with their error and no evidence ID, so they cannot be cited.

**How citations are checked:**
- **While the agent writes:** the reply grammar offers only evidence IDs and passage IDs that the investigation
  returned (Part 2.3).
- **When the agent finishes:** the harness checks the citations again. If a reply cites a missing result anyway,
  for example from a model that ignores the grammar, it is refused and the agent can correct it.
- **Afterwards:** the validator checks them a third time, from the trace alone.

**Caching:** no tool result is ever cached. Every result in a trace came from running the tool in that
investigation, and every `tool_call` says so with `"cached": false, "origin": "executed"`. The validator would
reject a result marked as cached unless it names where it came from.

The LLM server does reuse the prompt it has already processed (its prompt cache). This changes speed, not
results, and each `llm_call` records how many prompt tokens were reused.

## 3. Validation

`src/agent/validate.py` reads only the trace. It does not trust the harness's own bookkeeping.

| Check | What it verifies |
|---|---|
| Trace structure | One start and one finish event, a single investigation ID, all required fields, times in order |
| Unique call IDs | Tool and LLM call IDs are unique; every tool call links to a recorded LLM reply |
| Evidence IDs | Successful calls are numbered E1, E2, … in order; failed calls have none |
| Results preserved | Each result is stored, matches its SHA-256 and fits the tool's output schema; failed calls keep their error |
| Cached results marked | Any cached result names its origin |
| **Required tools completed** | Each of the four tools has at least one successful call |
| Status consistent | "Completed" only if every required tool succeeded and the agent wrote the assessment |
| Assessment valid | The assessment passes the final-assessment rules and is for the traced case |
| **Cited evidence resolves** | Every evidence ID in the key findings and source citations is a recorded successful result |
| Cited passages resolve | Each cited passage was returned by the search it cites |
| Totals consistent | The totals in the finish event match the events counted |
| Tool results reproduce | Optional (`--replay`): each successful call is run again with its recorded arguments and must give an identical result |

**Changed in Part 3.2:** the cited-evidence checks now cover the new assessment fields: each observed value names a
feature in its inspect_traffic result, and each supporting or opposing feature has the right sign. A 13th check,
"Grounding matches results", rebuilds the grounded justification from the recorded results and compares it with
the stored one. The traces below were recorded before this change, in the old format, so the current validator
rejects them. Their `.validation.json` files hold the result from that time. Part 3.2 has traces in the new
format.

The report separates two outcomes:
- `traceable`: every check except the required-tools check passes.
- `required_tools_completed`: all four required tools succeeded.

An investigation stopped by a tool failure can therefore be fully traceable but still fail completion. This is
the result Part 4's tool-failure experiment needs to show.

**What validation does not check.** These checks show that the claimed calls happened and that every citation
points to a real result. They do not show that a statement is true. The real trace below cites only resolving
evidence, yet one finding says src_bytes is "30 million bytes" when E1 records 302,421,117. Factual support is
reviewed by hand in Part 4.

## 4. Commands

Run one investigation, record it, validate it and replay its tool calls:

```powershell
.venv\Scripts\python.exe src\investigate.py FLOW-09206 --cases validation
```

Rerun a recorded investigation. The case, case file and model are taken from the trace. The rerun gets a new
investigation ID and trace, and is compared with the original:

```powershell
.venv\Scripts\python.exe src\investigate.py --rerun traces\FLOW-09206_INV-3277e8d5db89.jsonl
```

Validate a trace without the LLM. `--replay` also runs its tool calls again; this needs the data files but not
the model:

```powershell
.venv\Scripts\python.exe src\validate_trace.py traces\FLOW-09206_INV-3277e8d5db89.jsonl --replay
```

- **Exit code:** 0 if every check passes, 1 otherwise.
- **Validation report:** saved beside the trace as `<trace>.validation.json`.
- **Default cases:** `--cases agent` (the default) uses the held-out Part 4 cases. The demonstration here used
  `--cases validation`, so the held-out cases stay unseen.

## 5. Real run

Validation case FLOW-09206: a DoS flow that the detector also calls DoS. Console output, shortened (the agent's
reasons and the LLM call lines are left out):

```
INV-3277e8d5db89  case FLOW-09206  model Granite 4.2 3B (Q4_K_M (4-bit), Apache 2.0) on llama.cpp b13267, device: CPU only
  CALL-b1151626  inspect_traffic(case_id='FLOW-09206', focus='overview')  0.313 s
      -> E1: focus overview, 5 unusual values in the flow; shown: ['conn_state=RSTRH', 'src_bytes=302421117', ...]
  CALL-ba289b69  run_detector(case_id='FLOW-09206')  0.234 s
      -> E2: dos (scores {'benign': 0.0, 'bruteforce': 0.0001, 'dos': 0.9993, 'web': 0.0006}), model netslab-ids-...
  CALL-5d772dc9  explain_prediction(case_id='FLOW-09206', target_class=None, top_k=3)  0.016 s
      -> E3: class dos, logit 6.823; top: hist_dst_data +3.438, conn_state +1.898, src_ip_bytes +0.786
  CALL-9945bc7b  retrieve_knowledge(query='dos attack characteristics', top_k=3)  0.0 s
      -> E4: passages RFC4732-P10, RFC4732-P12, RFC4732-P11
  Finished: completed (agent finished). Decision attack / dos, severity medium, certainty high.
  4 tool calls, 5 LLM calls, 9020 tokens, 258.61 s

Validation: PASSED (12 of 12 checks)
```

- **Result:** all 12 checks pass, including the replay of the 4 tool calls.
- **Where the time goes:** the tools took 0.6 s in total. The rest of the 259 s was the LLM on the CPU.
- **Files:** the trace is [`traces/FLOW-09206_INV-3277e8d5db89.jsonl`](../../traces/FLOW-09206_INV-3277e8d5db89.jsonl)
  and its report is [`.validation.json`](../../traces/FLOW-09206_INV-3277e8d5db89.validation.json).

**Rerun** (`--rerun` on that trace), as investigation INV-7951fe6be4ec:

```
Rerun of INV-3277e8d5db89 as INV-7951fe6be4ec:
  same tool calls in the same order: yes
  calls with the same tool and arguments: 4, identical results: 4
  decision: attack before, attack now
```

- The new trace also passes all 12 checks.
- Every LLM reply and the whole final assessment are identical to the first run, as are the token counts (8,211
  prompt and 809 reply).
- Only the IDs, times and durations differ: 277 s against 259 s.
- Both traces are kept in `traces/`.

## 6. Review

| Check | Result |
|---|---|
| Unit tests | 53 pass, 9 of them new for the trace (`tests/test_trace.py`) |
| Events written during the run | A test reads the file while the investigation is still running: the earlier calls are already on disk |
| Failed calls kept | A test makes the detector fail once: the failed call is kept without an evidence ID, the retry succeeds, and the trace validates |
| Incomplete runs | A tool that always fails gives "traceable, but required tools not completed" |
| Tampering found | Eight separate edits to a valid trace each fail the right check: a changed result, a missing evidence ID, a passage from the wrong search, a cached result with no origin, renumbered evidence, wrong totals, a wrong assessment source and reordered events. A deleted call fails the required-tools check |
| Replay | A tool that now returns something different fails "Tool results reproduce" |
| Real run | Section 5: all checks pass |
| Labels | Traces contain only what the agent saw. Neither the case files nor the trace hold labels; the destination address stays hidden |

## 7. Limitations

- **Hashes are not signatures.** They show that a result was not changed by accident. Someone who edits a result
  can also recompute its hash.
- **A rerun may not reproduce the LLM exactly.** Greedy decoding with a fixed seed usually gives the same reply.
  However, prompt-cache reuse and thread timing in llama.cpp can change the last digits of calculations, so a rerun
  may differ. The tool results are exact; the replay check shows this.
- **The weights hash is not recomputed on each run.** It is the hash checked at download, and the trace also
  records the file's name and size. Hashing the 2 GB file every run would cost time and energy.
- **Times come from this laptop's clock.**
- **The validator checks traceability, not truth** (section 3).
