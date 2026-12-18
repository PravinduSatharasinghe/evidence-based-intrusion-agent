# Part 3.2: Grounding the scientific justification

Status: the final assessment is now built around evidence references. The agent says which result and which value
or feature it relies on, and what that means. Code copies the facts (values, benign references, record IDs,
contributions, explained class, output scale, passage sources) from the recorded tool results. Tested with
scripted runs and with Granite 4.2 3B on three validation cases.

## 1. The idea: the agent points, code copies

Part 3.1 showed the problem. A valid trace whose citations all resolved still contained a false number: the
agent wrote "large src_bytes (30 million bytes)" for a flow that sent 302,421,117 bytes. A 3B model retyping
values is a source of error, and a citation next to a sentence does not show that the sentence is right.

So the agent no longer retypes facts. Each part of the justification is a **reference** plus a **short meaning**:

| Brief element | What the agent writes | What code attaches from the results |
|---|---|---|
| Observed behaviour | Up to 3 × (inspect_traffic evidence ID, feature, meaning) | Value, benign reference, unusual flag, record IDs, call ID |
| Model evidence | Explanation evidence ID, up to 3 supporting and 2 opposing features, meaning | Explained class, method, output scale, base value, target logit, other-features total, each feature's value and contribution, and a fixed caution that attribution is not cause |
| Security interpretation | Up to 2 × (search evidence ID, passage ID, `how_it_relates`: one sentence on how this flow matches or differs from the passage) | Passage text, source title, source reference (URL or bibliographic record), call ID |
| Uncertainty | Certainty, 1–2 benign alternatives, 1–2 limitations, a proportionate response | Detector score next to the certainty, with the difference stated; conflicting evidence (see §3) |

The grounded justification is stored in the trace's `investigation_finished` event as `grounding`, next to the
agent's own assessment, and printed at the end of each run.

Code: `src/agent/schemas.py` (the fields), `src/agent/grounding.py` (the grounding), `src/agent/harness.py`
(what is offered and accepted), `src/agent/validate.py` (independent check).

## 2. References can only name what the case returned

Three layers check every reference. All three use the same rules.

1. **What the LLM is offered.** The reply grammar lists, as fixed choices, only this case's evidence IDs per tool,
   the features shown in each inspect_traffic result, the features with a positive contribution (supporting) or
   negative contribution (opposing) in each explanation, and the passages each search returned. A feature with
   the wrong sign cannot be generated. If nothing was inspected, only `insufficient_evidence` is offered. If the
   prediction was explained, `model_evidence` is required.
2. **What the harness accepts.** Before a finish is accepted, `reference_problems` checks the same rules again on
   the parsed reply. A failing reply is refused with the reason, and the agent can correct it.
3. **What the validator confirms.** From the trace alone, the validator rechecks every reference and then
   rebuilds the grounding from the recorded results. The rebuilt grounding must equal the stored one (new check
   13, "Grounding matches results"). If a value in the stored grounding is edited, validation fails.

A harness-written assessment (after a stop on a limit) names no evidence, so it is not required to describe the
explanation. It interprets nothing.

## 3. Uncertainty, conflict and score versus certainty

- **Score versus certainty.** The grounding always states the detector's top score and evidence ID, and says that it
  is the classifier's output, while the certainty is the agent's judgement after weighing all the evidence. The
  prompt says the same. Low certainty still forces `insufficient_evidence`, as before.
- **Conflicting evidence** is gathered by code, not left to the agent:
  - every weak or conflicting evidence note the harness raised during the run (Part 2.1 rules), including notes
    that a later call settled, because the reader should still see that the evidence once disagreed;
  - a decision that disagrees with the detector (benign against an attack prediction, attack against a benign
    one, or a different attack class);
  - for an attack decision, every listed feature that opposes the explained class;
  - for a benign decision, every inspected value that is unusual for benign traffic.
- **Alternatives and missing context** are written by the agent (`alternative_explanations`, `limitations`).
  The harness still refuses benign or attack while a conflict note is unsettled, so the agent must gather more
  evidence or choose `insufficient_evidence`.

## 4. Numbers the agent writes

The agent is told not to repeat numbers, but it can still write them. `numbers_not_in_evidence` reads every
text the agent wrote and lists each number that no tool result in the case contains. It handles thousands
separators, "million" and "thousand", and percentages of a score. A number counts as found if it is within 1% of
a result value or within the rounding of how it was written. Evidence IDs, case IDs and passage IDs are not read
as numbers. Only an assessment the agent wrote is read: a harness-written one quotes errors and limits.

The list is stored in the grounding and shown in the validation report under `for_review`. It **does not fail
validation**, for two reasons:
- a number can be correct but derived (for example, a ratio of two results), which this check cannot verify;
- small numbers (1, 2, 3) match some value in almost any result, so the check is a filter for review, not a
  proof of support.

The test case is the real error from Part 3.1: "30 million" is flagged for 302,421,117 bytes, while
"302,421,117", "about 302 million" and "99.9%" for a score of 0.9987 are accepted.

## 5. Changes to the prompt and limits

- The FINISH section of the system prompt now describes the four parts, says that values are attached
  automatically, and asks for one short sentence per text. Saved as `reports/part3_2/system_prompt.txt`.
  The Part 2.3 prompt stays in `reports/part2_3/system_prompt.txt`.
- Field order: case ID, observed behaviour, model evidence, source citations, justification, then the decision.
  The evidence comes first so the decision follows from it, as in Part 2.3.
- Reply limit raised from 1,600 to 1,900 tokens. The longest valid finish (every text and list at its maximum)
  must fit at 2 characters per token. A test enforces this.
- Justification shortened from 500 to 400 characters, and source citations from 3 to 2, since the evidence now
  has its own fields.
- After the real runs (§7): the citation text is named `how_it_relates` (first `link`) and must be words, not a web
  address. The reply grammar cannot produce `/`, `:` or `%` in it (pattern `^[^/:%"\\\n\r\t]{10,200}$`), and the
  harness refuses text with fewer than three words or containing `www.`. The justification is asked for in at
  most two short sentences.

## 6. Tests

63 tests pass (`python -m unittest discover -s tests`). New or changed for Part 3.2:

| Test | Shows |
|---|---|
| `test_grounding.Grounding` (5) | Values, references, contributions and sources come from the results; score and certainty are kept apart; conflicts are listed; harness assessments ground without references, and their text is not number-checked |
| `test_grounding.Numbers` (3) | The "30 million" error is flagged; correct forms are accepted; every agent text is read |
| `test_references_must_match_the_results` | Wrong feature, wrong tool, wrong sign, missing model evidence, a URL, a non-sentence or a quote in `how_it_relates`: each refused with its reason |
| `test_only_returned_evidence_features_and_passages_can_be_cited` | The offered grammar rejects the same six mistakes |
| `test_nothing_observed_allows_only_insufficient_evidence` | Without an inspect_traffic result, benign and attack are not offered |
| `test_tampering_is_detected` | Now also edits a grounded value; "Grounding matches results" fails |
| `test_longest_valid_finish_fits_in_one_reply` | The new maximum fits in 1,900 tokens |

## 7. Real runs with Granite 4.2 3B

Three validation cases (not test cases): a benign flow, a DoS flow, and a benign flow the detector wrongly
calls DoS with a low score. The true labels are used only here, to judge the outcome; the agent never sees them.

### 7.1 First runs, and what they changed

Traces: `traces/part3_2_first_runs/`.

| Case | Truth | Detector | Agent | Validation |
|---|---|---|---|---|
| FLOW-04488 | benign | benign 0.9998 | benign, high certainty | 13 of 13 passed |
| FLOW-09206 | dos (tcp_ack) | dos 0.9993 | attack / dos, high certainty | 13 of 13 passed |
| FLOW-08974 | benign | dos 0.5909 | insufficient_evidence, low certainty | 13 of 13 passed |

All three decisions were acceptable. In FLOW-08974 the harness noted the low score, the grounding listed that note
as conflicting evidence, and the agent did not accept the detector's false alarm.

The grounding exposed four weaknesses in the agent's own text:
1. **Every citation link was a URL** (4 of 4 links), which connects nothing to the flow. Fixed in §7.2.
2. **The FLOW-08974 justification hit the 400-character limit** and was cut off mid-word. Fixed in the prompt
   (at most two short sentences).
3. **A number attached to the wrong feature.** For FLOW-04488 the agent wrote "443 (web port, same in 48.9% of
   benign flows)" for `dst_port`, whose result says "not compared". The 48.9% belongs to `dst_port_group = web` in
   the same result. The number check cannot catch this, because the number exists. Not fixed: it is a known limit
   (§8).
4. **"404" was flagged** in an alternative explanation for FLOW-08974. It was a hypothetical example (an HTTP 404
   error), not a claim about the flow. This is the kind of review item the check is meant to surface; it is
   correct not to fail validation on it.

### 7.2 Making the citation text a sentence took four attempts

**Second runs: refuse a URL after the reply** (`traces/part3_2_second_runs/`). A link containing `://` or `www.` was
refused with the reason. Granite kept writing the URL anyway:

| Case | Refused replies | Outcome | Time |
|---|---|---|---|
| FLOW-09206 | 2 | attack / dos, correct, with two real link sentences | 778 s |
| FLOW-08974 | 4 (the limit) | the harness stopped the run and wrote `insufficient_evidence` | 833 s |
| FLOW-04488 | 3, then the 900 s limit | the harness stopped the run and wrote `insufficient_evidence` | 901 s |
| FLOW-04488 (again, after a fix to the number check) | 1, then stopped by hand when the next fix was ready | none | |

Each refusal costs a full finish reply (2–3 minutes on this CPU), so the runs neared or hit the 900 s limit. Every
outcome was safe, but only one of the three runs that finished ended with the agent's own assessment. Refusing after the fact is
the wrong tool for a small model that copies what it has just read.

**Third runs: forbid the address in the grammar** (`traces/part3_2_third_runs/`). The link got the pattern
`^[^/:%]{10,150}$`. All three runs then failed with HTTP 500 from llama-server ("output that does not match the
expected peg-native format"). The cause: llama.cpp applies a pattern to the raw characters without JSON escaping,
so `[^/:%]` still allowed a bare `"` or newline, which can end the JSON string early. A direct test before this
had passed only because that output happened to contain no quote.

The harness handled the failure as designed: two attempts, then a stop with a harness-written
`insufficient_evidence`, and all three traces passed validation. These runs also showed that the number check
read the harness's own text ("HTTP 500"), so it now reads only an assessment the agent wrote.

**Fix:** the pattern also excludes quote, backslash, newline, carriage return and tab. Tested directly on the
server with a prompt that asks for quotes, a line break and a URL: the reply stayed valid JSON with no address.
A test now checks that a quote in a link is refused.

**Fourth runs: the grammar held, but the name still said "URL"** (`traces/part3_2_fourth_runs/`). Replies stayed
valid, yet Granite still tried the address first, bending it to fit the grammar:
`https.www.rfc-editor.org.rfc.rfc4732.txt`, `https?community.owasp.org?attacks?xss?…`. The word check refused these,
and after two refusals it wrote real sentences:

| Case | Refused replies | Outcome | Time |
|---|---|---|---|
| FLOW-04488 | 2 | benign, correct | 709 s |
| FLOW-09206 | 2 | attack / dos, correct | 798 s |
| FLOW-08974 | – | cut off when the app session ended; no result | |

Both good sentences were cut at the 150-character limit ("…this flow shows no ").

**Fix:** the field was named `link`, which to a small model means a URL. It is now `how_it_relates`, described as
"one sentence in words". The limit is 200 characters, and the reply limit is 1,900 tokens so the longest valid
reply still fits (1,817 tokens at 2 characters per token).

### 7.3 Final runs

Traces: `traces/FLOW-04488_INV-16551f8cd82b.jsonl`, `traces/FLOW-09206_INV-e025f92e7a80.jsonl`,
`traces/FLOW-08974_INV-6648aa21d3bb.jsonl`. All three runs used the same code (hash `d48b7715d512…`, recorded in each
trace), which was the code in this folder at the end of Part 3.2.

**Changed in Part 3.3:** the assessment and grounding formats changed again (`rests_on`, linked justification,
severity rule), so these traces no longer pass the current validator. On 17 December, a check with the Part 3.3 code
overwrote `FLOW-09206_INV-e025f92e7a80.validation.json`. It now holds that later FAILED result, not the original
13 of 13 shown in the table below. `validate_trace.py` now keeps an existing report unless `--overwrite` is given.
The other two validation files are unchanged.

| Case | Truth | Detector | Agent | Refused | Time | Tokens | Validation (with replay) | Numbers for review |
|---|---|---|---|---|---|---|---|---|
| FLOW-04488 | benign | benign 0.9998 | benign, high certainty | 0 | 287 s | 9,505 | 13 of 13 | none |
| FLOW-09206 | dos (tcp_ack) | dos 0.9993 | attack / dos, medium severity, high certainty | 0 | 299 s | 9,868 | 13 of 13 | 18.6, 2.56 |
| FLOW-08974 | benign | dos 0.5909 | insufficient_evidence, low certainty | 0 | 337 s | 9,692 | 13 of 13 | none |

Every citation now carries a sentence, and no reply was refused, so run times are back to about 5 minutes.

**Grounded justification for FLOW-09206 (excerpt, printed by `investigate.py`):**
- *Observed behaviour:* `conn_state = RSTRH` (E1, record FLOW-09206); benign reference "same value in 0.2% of
  benign flows", unusual. Agent: "value RSTRH, which is unusual (0.2% of benign flows), compared to typical connection states".
- *Model evidence:* exact SHAP for a linear model, explained class **dos**, scale "dos logit (before softmax)";
  supporting `hist_dst_data = 0` (+3.438), `conn_state = RSTRH` (+1.898), `src_ip_bytes = 160` (+0.786), plus the
  caution that contributions do not show what caused the traffic.
- *Security interpretation:* RFC4732-P10, "RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links",
  https://www.rfc-editor.org/rfc/rfc4732.txt. Agent: "Explains typical DoS behavior where excessive
  non-congestion-controlled traffic causes link congestion."
- *Uncertainty:* "The detector score of 0.9993 for dos (E2) is the classifier's output. The assessment certainty,
  high, is the agent's judgement after weighing all the evidence."

**What a reviewer still has to judge.** These are the agent's sentences, which grounding does not verify:
1. **Invented ratios, caught.** For FLOW-09206 the agent wrote "18.6x higher than benign median (40)" and "2.56x"
   for 75,610,000 and 86,790,000 bytes per packet. The true ratios are about 1.9 and 2.7 million. Both numbers are
   listed for review. The values next to them are correct, because code copied them.
2. **A qualitative claim with no support, not caught.** For FLOW-08974 the agent called `history = ShADTadtFR`
   "unusual", but the result says "not compared". No number is involved, so the check cannot see it.
3. **Passages that do not fit, said honestly.** For the benign FLOW-04488 the agent cited an SSL renegotiation
   attack passage and wrote that it is "not directly applicable to this benign flow". That is a correct statement,
   but the citation adds little.
4. **A mechanism that is close but not exact.** FLOW-09206 is a TCP ACK flood. The agent linked it to link
   congestion in general (RFC 4732 §2.7), which is consistent with a flood but does not name the ACK mechanism.
5. **Implausible traffic values taken at face value.** 75,610,000 bytes per packet is physically impossible (an
   Ethernet frame carries at most about 9,000 bytes). The value most likely comes from how Zeek counts bytes on
   connections it saw only partly (here RSTRH: no SYN from the originator). The agent read it as "large data per
   packet". This is a data-quality limit of the dataset that the agent cannot detect from one flow.
6. **FLOW-08974:** the justification argues for DoS, while the decision is `insufficient_evidence` with low
   certainty and medium severity. The outcome is right for a true benign flow, but the text and the severity do
   not match the decision. This matters for the incident report in Part 3.3.

## 8. Limits of this part

- Grounding guarantees that the **facts attached** are the tool results. It does not guarantee that the
  agent's **meaning** sentences are right. A meaning can still misread a value, or link a passage that does not
  fit. That needs the manual audit in Part 4.
- Feature attribution explains the logistic-regression detector's score on its logit scale. It does not show what
  caused the traffic. The grounding says so in every report.
- A retrieved passage describes an attack mechanism in general. It does not show that this flow is an attack.
  The `how_it_relates` sentence is where the agent must connect the two, and its quality is not checked automatically.
- The number check is a review aid with known blind spots (§4).
