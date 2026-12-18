# Part 3.3: Final assessment and incident report

Status: every investigation now ends with two files beside its trace. One is a structured final assessment
(`.assessment.json`). The other is a readable incident report (`.report.md`). Both are built from the trace alone,
so they can be regenerated and checked for any recorded investigation. Tested with scripted runs and with
Granite 4.2 3B on three validation cases.

## 1. What the brief asks for, and where it is

| Brief element | Structured assessment (JSON) | Incident report (Markdown) |
|---|---|---|
| Case ID | `case_id` | Title and summary table |
| Benign, attack or insufficient-evidence decision | `decision` | Headline and summary table |
| Suspected class where supported | `suspected_class` (required for attack, null for benign, optional when undecided) | Summary table |
| Severity | `severity` (defined in §3) | Headline and summary table |
| Key findings | `key_findings`: detector, up to 3 observed values, model evidence; each with its evidence ID | "Key findings" |
| Evidence and source citations | `evidence` (every tool call, failed ones too, with call ID, arguments, status, duration and result SHA-256), `source_citations` (passage ID, source title and reference) | "Security interpretation and source citations", "Evidence and provenance" |
| Alternative explanations | `alternative_explanations` | "Uncertainty" |
| Limitations | `limitations` | "Uncertainty" |
| Proportionate recommended response | `response`: policy tier (§3) and the agent's suggested steps | "Recommended response" |
| Concise justification linked to observable evidence | `justification`: the agent's text and the evidence IDs it rests on (§4), with their tools | "Decision justification", ending "Rests on: E1 (inspect_traffic), …" |

Each record also has:
- the certainty, kept apart from the detector score;
- conflicting evidence;
- items for review;
- provenance: model, runtime, code hash, trace file and its SHA-256, totals and the validation result.

Code: `src/agent/report.py` (record and report), `src/agent/policy.py` (severity and response policy),
`src/incident_report.py` (command).

## 2. Who wrote what

The report separates three kinds of text, so a reader knows what to trust:

1. **Statements written by code from tool results.** For example, "conn_state = RSTRH (benign reference: same
   value in 0.2% of benign flows; unusual)", or "Explanation of class dos on the dos logit…: supporting
   hist_dst_data = 0 (+3.438)". Their facts are the recorded results, and the validator rebuilds them.
2. **The agent's reading,** shown in italics after "Agent:": the meanings of findings, how a passage relates to
   the flow, the justification, alternatives, limitations and suggested steps.
3. **Fixed text from the policy:** the response tier, the caution that attribution is not cause, the caution that
   a general passage does not prove an attack, and the note that the detector score is not the certainty.

If the agent did not finish, the report says at the top that the harness wrote the assessment and that it
interprets no evidence.

## 3. Severity and a proportionate response

**Severity** was chosen by the agent with no definition. In Part 3.2 this gave "medium" for a case it could not
decide (FLOW-08974). It now has definitions, quoted in the prompt from `policy.py`:

| Severity | Meaning |
|---|---|
| low | probing or a single failed attempt, with no sign of effect on the target |
| medium | an attempt that could degrade a service or gain access if it continued or succeeded |
| high | evidence in this flow that the attack is affecting availability or has gained access |

Benign is always `none`. An `insufficient_evidence` decision is now always `undetermined`, enforced by the reply
grammar and the schema: without a decision there is no impact to rate. The detector's class and score still
appear in the report for triage.

**Proportionality** is set by a fixed policy from the decision, certainty and severity, not by the agent's wording:

| Decision | Certainty | Severity | Tier | Allowed |
|---|---|---|---|---|
| benign | any | none | no action | Close the alert, keep routine monitoring |
| insufficient_evidence | low | undetermined | human review | Analyst review; no automatic containment |
| attack | medium | any | review then contain | Analyst confirms before containment |
| attack | high | low | monitor | Monitor and investigate; no containment yet |
| attack | high | medium | contain | Contain in proportion once scope is confirmed |
| attack | high | high | contain and escalate | Contain now and escalate |

The agent's own suggested steps are shown under the policy. If they include containment (block, isolate,
quarantine, rate-limit, …) where the tier allows none, the report flags them for review and says that the policy
governs. The prompt gives the agent the same policy, so it knows the rule it is held to.

## 4. Justifications linked to evidence

The first attempt was an instruction in the prompt: name the evidence IDs in the justification. Granite named none
in 3 of 3 runs (§7.1). As in Part 3.2, an instruction in words did not hold, but a field does:

- **`rests_on`**, written just before the justification: the evidence IDs the decision rests on. The reply grammar
  offers only this investigation's results. A benign or attack decision needs at least one, and up to 4 are allowed.
- Any evidence ID the agent writes in any of its sentences must also be a result in this investigation. The harness
  refuses the reply otherwise, and the validator checks it again.
- The report ends the justification with "Rests on:", which lists each ID with the tool that produced it.
- A harness-written assessment rests on nothing, because it interprets no evidence, even though its text lists the
  results gathered before the stop.

The prompt still asks that an undecided justification say what is missing or conflicting.

## 5. Commands

```powershell
.venv\Scripts\python.exe src\investigate.py FLOW-09206 --cases validation      # writes all four files
.venv\Scripts\python.exe src\incident_report.py traces\<trace>.jsonl --replay  # rebuild from a trace
```

`incident_report.py` validates the trace first (with `--replay`, every tool call is run again) and puts the result
into both files. A trace that fails validation still gets a report, and the report says it failed.

## 6. Tests

72 tests pass. New in `tests/test_report.py` (9):

| Test | Shows |
|---|---|
| `test_attack_report_has_every_required_element` | Every element in §1 appears in the record and the report |
| `test_statements_come_from_the_results` | Finding statements and result hashes are the recorded ones |
| `test_detector_score_is_labelled_as_not_the_certainty` | Score and certainty are kept apart |
| `test_harness_written_assessment_says_so` | A stopped run is labelled, with tier human review, and rests on no evidence |
| `test_record_is_plain_json` | The record survives a JSON round trip |
| `test_tier_follows_decision_certainty_and_severity` | All six policy rows |
| `test_containment_beyond_the_tier_is_flagged` | "Quarantine" in an undecided case is flagged; containment within the tier is not |
| `test_undecided_case_cannot_have_a_severity` | `insufficient_evidence` with severity medium is refused |
| `test_unknown_evidence_id_in_the_text_is_refused` | A justification naming E9 is refused |

Also changed in `test_harness.py`: the offered grammar refuses `rests_on` naming an unknown ID, or an empty
`rests_on` for an attack. The field-order and longest-reply tests include `rests_on`, and the longest valid reply
still fits in 1,900 tokens.

## 7. Real runs with Granite 4.2 3B

The same three validation cases as in Part 3.2. True labels are used only to judge the outcome.

### 7.1 First runs (`traces/part3_3_first_runs/`)

| Case | Truth | Detector | Agent | Severity | Tier | Refused | Time | Validation |
|---|---|---|---|---|---|---|---|---|
| FLOW-04488 | benign | benign 0.9998 | benign, high certainty | none | no action | 0 | 382 s | 13 of 13 |
| FLOW-09206 | dos (tcp_ack) | dos 0.9993 | attack / dos, high certainty | medium | contain | 0 | 324 s | 13 of 13 |
| FLOW-08974 | benign | dos 0.5909 | insufficient_evidence, low certainty | undetermined | human review | 0 | 297 s | 13 of 13 |

The severity rule worked: FLOW-08974, which got "medium" in Part 3.2, is now `undetermined`, with tier human review.
No suggested step went beyond its tier, and no number was flagged.

**The gap: no justification named an evidence ID** (0 of 3), so every report said "Rests on: no evidence ID named in
the justification". Fixed with the `rests_on` field (§4).

Other points for the Part 4 audit, from reading the reports:
- FLOW-08974 justification: "repeated HTTP errors and abnormal connection history". `http_status_error` is
  a 0/1 flag: it shows that an HTTP error status occurred, not how often, so "repeated" is not supported. The justification argues for DoS while the decision is
  undecided; the alternatives and limitations carry the doubt.
- FLOW-09206 limitation: "Cannot fully rule out dos without observing timing…". The logic is inverted: for an
  attack decision, the open question is whether it could be benign.
- FLOW-08974 limitation: "without Zeek documentation, its meaning is unclear" (of the history string). The
  agent's own search returned ZEEK-P3, "Zeek conn.log documentation, Connection history letters" (E4), so the
  explanation was in its context. It neither used nor cited it. The documentation was there; the agent did not use
  what it had retrieved.

### 7.2 Second runs, with `rests_on` (`traces/part3_3_second_runs/`)

| Case | Agent | Tier | Refused | Time | Validation | Rests on |
|---|---|---|---|---|---|---|
| FLOW-04488 | benign, high certainty | no action | 0 | 327 s | 13 of 13 | E1, E2, E3, E4 |
| FLOW-09206 | attack / dos, medium severity, high certainty | contain | 0 | 304 s | 13 of 13 | E1, E2, E3, E4 |
| FLOW-08974 | insufficient_evidence, low certainty | human review | 0 | 297 s | 13 of 13 | E1, E2, E3, E4 |

Every report now links its justification to evidence. The agent listed all four results each time, which is
true but does not show which result mattered most.

Two reasons to run once more:
1. **Alternatives for a benign decision.** The prompt asked for "benign explanations" in every case. So for the
   benign FLOW-04488, the agent gave another benign reading ("a legitimate user session…"), which tests nothing.
   For a benign decision, the useful alternative is how the flow could still be an attack. The prompt now asks for
   that.
2. **Code hash.** FLOW-04488 started before an unrelated edit to `validate_trace.py`, so its recorded code hash
   differed from the other two. The final runs were made with no source change during the batch.

### 7.3 Final runs

Files (trace, validation, assessment and report for each), all from the same code (hash `0506c716fb19…`):
- `traces/FLOW-04488_INV-be91af327e38.*`
- `traces/FLOW-09206_INV-960ec13a712c.*`
- `traces/FLOW-08974_INV-66e1894d1c14.*`

| Case | Truth | Detector | Agent | Severity | Tier | Rests on | Refused | Time | Tokens | Validation |
|---|---|---|---|---|---|---|---|---|---|---|
| FLOW-04488 | benign | benign 0.9998 | benign, high certainty | none | no action | E1, E2, E3 | 0 | 292 s | 10,435 | 13 of 13, with replay |
| FLOW-09206 | dos (tcp_ack) | dos 0.9993 | attack / dos, high certainty | medium | contain | E1–E4 | 0 | 426 s | 10,960 | 13 of 13, with replay |
| FLOW-08974 | benign | dos 0.5909 | insufficient_evidence, low certainty | undetermined | human review | E1, E2, E3 | 0 | 340 s | 10,666 | 13 of 13, with replay |

No suggested step went beyond its tier, and no number was flagged. In FLOW-09206 the agent suggests rate limiting
and, if the attack persists, blocking. Both are allowed under "contain".

The FLOW-08974 report (the detector's false alarm) is a good example of the whole chain:
- the harness note on the low score is listed as conflicting evidence;
- the decision is undecided, with severity undetermined;
- the policy tier is human review, and the agent suggests inspecting the raw packets.

**The alternatives fix did not take.** For the benign FLOW-04488 the agent still wrote a benign alternative ("The
flow could be a legitimate SSL connection…"). This is the third time in this project that an instruction in words
had little effect on Granite (after the URL in citations and the evidence IDs in the justification). A structured
field fixed the other two. Here it is left as a known weakness for the Part 4 audit, because a field cannot easily
say what a good alternative is.

**What a reviewer still has to judge** (the agent's sentences, checked by hand against the results and the
knowledge collection):
1. **Wrong readings of Zeek states.** In FLOW-09206 the agent read RSTRH as "established connection with high
   resource usage". ZEEK-P2 in our own collection says: "Responder sent a SYN ACK followed by a RST, we never saw a
   SYN from the (purported) originator". In FLOW-04488 it read RSTR as "normal for initial connection"; ZEEK-P2 says
   "Responder sent a RST". The facts beside both notes are correct, because code wrote them; the readings are not.
2. **Score language that contradicts the evidence.** FLOW-08974's justification says the detector "strongly
   classifies as dos (score 0.5909)", in the same report that lists the harness note "the top detector score is
   only 0.59". The justification also still argues for DoS rather than saying what is missing; the limitations do
   that instead.
3. **Text cut at the length limit.** One FLOW-09206 alternative stops mid-sentence ("…and explanation align").
4. **Volume claims from one flow.** "High-volume characteristics" (FLOW-09206) rests on byte counts that are most
   likely Zeek accounting artefacts (Part 3.2, §7.3 item 5), and one flow cannot show volume over time.

## 8. Limits

- The policy tier is a fixed rule for this exercise. It is not an operator's playbook: a real SOC would also weigh
  asset value and the scope across many flows, which one flow cannot show.
- Severity is still the agent's judgement within the definitions. One flow rarely shows whether an attack
  succeeded, so "high" should be rare.
- The containment check looks for words, so it can miss steps phrased differently. It is a review aid.
- The record and the report are only as good as the agent's sentences. Grounding guarantees the facts attached,
  not the agent's reading (Part 3.2, §8).
- Traces from Parts 3.1 and 3.2 use earlier formats and do not pass the current validator. Their saved
  validation files hold their results from that time.
