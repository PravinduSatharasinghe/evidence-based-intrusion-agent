# Part 4: Evaluating quality and efficiency

Status: complete (2026-12-18). All runs used code `cfccbc21def6`; the manual audit (§6) was judged by a person.

The code hash covers every file in `src`. Four analysis scripts were added after the runs: `compare_configs.py`,
`analyse_tool_failure.py`, `make_audit_sheet.py` and `score_audit.py`. That changes the current hash, but the
hash of the other files is still `cfccbc21def6`, so nothing the runs used was changed.

## 1. What the brief asks, and where it is answered

| Brief (Part 4) | Where |
|---|---|
| A fixed subset of ≥ 20 held-out cases covering benign and all selected attack classes, with difficult and misclassified examples; selection explained; labels hidden | §2 |
| Decision accuracy, macro F1, false-positive rate, abstention and incomplete rates; how undecided cases are counted; coverage | §3, §5.1 |
| Required tools completed, evidence references that resolve, a defined unsupported-claim rate | §3, §5.3, §6 |
| Manual audit of benign, attack and difficult cases | §6 |
| One controlled tool-failure experiment, labelled apart | §7 |
| Baseline vs one efficiency configuration on the same cases and hardware | §4, §8 |
| Latency, input/output tokens, tool and LLM calls, peak memory; tools and retrieval inside the boundary | §4.3, §8 |
| Energy per investigation: hardware, method, scope, measured or modelled; repeats and variation | §4.2, §8 |
| Setup and training apart from steady state; warm-up and cache conditions; components outside the boundary | §4.3, §4.4 |

## 2. Evaluation cases

`src/select_eval_cases.py` chose the cases before any agent run on held-out data. The selection rule is written in
the script's docstring, and the seed is 2026. All cases are from `data/agent/cases.parquet`, the held-out file:
test-split flows of the trained classes, and Probe flows, none of which was used in training.

| Group | Cases | How chosen |
|---|---|---|
| Benign | 7 | 4 the detector gets right; 3 detector false alarms, one of each kind in the test errors: ICMP "OTH" scored dos (0.91), HTTP scored web (0.9997), a reset connection "ShR" scored dos (0.68) |
| Brute force | 3 | 2 SSH, 1 FTP |
| DoS | 5 | tcp_ack, syn, udp, slowloris (detector right), and the only DoS detector error: slowloris scored web |
| Web | 5 | dir_bruteforce, http_flood, xss, sql_injection (detector right), and an sql_injection the detector scored benign |
| Probe (unseen class) | 4 | One for each class the detector gives Probe flows: benign, bruteforce, dos, web |

Of the 20 cases from the trained classes, the detector gets 5 wrong. On the full test set it gets 26 of
2,093 wrong (1.2%). The set is deliberately hard, so the agent's numbers here are **not** an estimate of its
accuracy on ordinary traffic. The point is to see what the agent does when the detector is right and when it is
wrong, on the same cases.

The labels stay in `reports/part4/eval_cases_private.csv`. The agent reads only `data/agent/` and
`data/knowledge/`, and `eval_cases.json` lists only case IDs, in a shuffled order.

## 3. Metrics and how cases are counted

Defined in `src/score_eval.py` before the runs:

- **Agent label:** benign; for an attack, its suspected class; "undecided" for insufficient_evidence.
- **Decision accuracy** and **macro F1** over the four trained classes. An undecided case counts as wrong: it
  lowers the recall of its true class. **Coverage** (the share decided) and accuracy on the decided cases are
  reported beside them. No case is dropped.
- **False-positive rate:** benign cases decided "attack", over all benign cases. Benign cases left undecided are
  not false positives; they are shown separately.
- **Abstention rate:** insufficient_evidence over all cases. **Incomplete rate:** investigations that ended
  without a successful call to every required tool, or by a harness stop.
- Probe cases are reported apart: the agent can only call them an attack of class "other" or of a trained class.
- The **detector on the same cases** is scored the same way, for comparison.
- **Required tools completed:** investigations with a successful call to each of the four tools.
- **References that resolve:** each observation, model evidence, citation, rests_on ID and evidence ID named in a
  text, checked against the results in the same trace.
- **Unsupported-claim rate**, in two parts:
  1. automated: numbers the agent wrote that no tool result contains, over all numbers it wrote;
  2. manual (§6): claims judged unsupported by the evidence, over all claims audited.

## 4. Configurations and measurement

### 4.1 The two configurations

Both use Granite 4.2 3B (Q4_K_M) on llama.cpp b13267, CPU only (4 threads), temperature 0, seed 42, the same
system prompt, tools, knowledge collection, evidence rules and validation.

| | Baseline | Lean |
|---|---|---|
| llama-server | started for each investigation: nothing cached | started once per batch: the system prompt is read once and then reused from the server's prompt cache |
| Step reason (written with every step) | up to 200 characters | up to 100 characters (the prompt already asks for under 20 words) |
| Passages per knowledge search | up to 3 | up to 2 |

**Why these changes:** measured on the Part 3.3 runs, about two-thirds of an investigation is the model writing
tokens (3.8–5 tokens/s). The step reason hit its 200-character limit in almost every step, about 50 tokens written
five times per case. Reading the 1,159-token system prompt took about 44 s per case. The final assessment's
limits are unchanged: shorter limits there would cut sentences.

### 4.2 Energy

Measured, not modelled. Windows publishes the processor's RAPL energy counters as the "Energy Meter" performance
counters, which `src/agent/meter.py` reads through the PDH API:
- package (cores, integrated GPU, uncore);
- DRAM.

**Unit check:** the counter is in picowatt-hours. Over a 3 s sample, it gave 7.69 W, matching the counter set's own
power reading of 7,690 mW.

**Scope:**
- The counters cover the whole processor and memory, so the Claude desktop app and Windows background work are
  included.
- So each batch starts with a 60 s idle reading. Results are given in total (the headline) and above idle.
- The idle readings varied from 1.9 to 13.3 W with background load. Subtracting each segment's own reading
  therefore adds that noise, so the comparison subtracts one common idle power, the median of all six readings
  (3.65 W), from every investigation (§8).
- Outside the boundary: display, disk, Wi-Fi, battery charging and the rest of the laptop. The laptop was on
  mains power.

**Hardware:** HP Laptop 15s-du1xxx with an Intel Core i5-10210U (4 cores, 8 threads, 15 W TDP), 7.8 GB RAM and
Windows 11 Home. The NVIDIA MX130 is not used.

### 4.3 Boundary, setup and cache conditions

- **One investigation** runs from just before the first LLM call to the final assessment. It includes every tool
  call, the detector, SHAP and the BM25 knowledge search.
- **Setup** (starting llama-server and loading the 2.1 GB model) is measured separately:
  - baseline: once per investigation;
  - lean: once per batch.
- **After the boundary:** validation with replay and writing the report files.
- **Detector training** (Part 1) and the knowledge build (Part 2.2) are one-off costs and are not included.
- **Cache conditions:**
  - baseline: every investigation starts with an empty prompt cache;
  - lean: the first case of a batch starts empty, and the rest reuse the system prompt.
  - The operating system's file cache holds the model file in both after the first load.

### 4.4 Repeats

Each configuration ran the 24 cases twice, in the order baseline, lean, baseline, lean (17–18 December), so that
drift (heat, background load) falls on both.

Each lean run was stopped once when the desktop session ended, and resumed: cases already measured were kept,
and a partly run case was moved aside and run again from the start. Each lean run therefore has two server
starts, and the first case after each start ran without the cached system prompt. This works slightly against
lean.

## 5. Decision quality

### 5.1 Scores on the 20 trained-class cases

All four batches give exactly the same aggregate scores. The baseline repeats made the same decisions with the
same token counts, and so did the lean repeats; the two configurations differ on three cases (§8.4).

| | Agent (each of the 4 batches) | Detector alone, same cases |
|---|---|---|
| Decision accuracy (undecided counts as wrong) | 0.55 (11/20) | 0.75 (15/20) |
| Macro F1 (benign, brute force, DoS, web) | 0.68 | 0.78 |
| Per-class F1: benign / brute force / DoS / web | 0.73 / 1.00 / 0.50 / 0.50 | 0.67 / 1.00 / 0.73 / 0.73 |
| Coverage (share decided) | 0.65 (13/20) | 1.00 |
| Accuracy on decided cases | 0.85 (11/13) | 0.75 |
| False-positive rate (benign called attack) | 2/7 = 0.29 | 3/7 = 0.43 |
| Benign cases left undecided | 1/7 | – |
| Abstention rate (insufficient_evidence) | 0.35 | – |
| Incomplete rate | 0 | – |

Per case (✓ right, ✗ wrong, – undecided):

| Case | Truth | Detector | Agent, baseline (both runs) | Agent, lean (both runs) |
|---|---|---|---|---|
| FLOW-00235 | benign | benign ✓ | benign ✓ | benign ✓ |
| FLOW-01907 | benign | benign ✓ | benign ✓ | benign ✓ |
| FLOW-06810 | benign | benign ✓ | benign ✓ | benign ✓ |
| FLOW-09060 | benign | benign ✓ | benign ✓ | benign ✓ |
| FLOW-05499 | benign | web ✗ (0.9997) | web ✗ | web ✗ |
| FLOW-03556 | benign | dos ✗ (0.91) | dos ✗ | – |
| FLOW-05422 | benign | dos ✗ (0.68) | – | dos ✗ |
| FLOW-09623 | brute force (ssh) | ✓ | ✓ | ✓ |
| FLOW-10469 | brute force (ssh) | ✓ | ✓ | ✓ |
| FLOW-10274 | brute force (ftp) | ✓ | ✓ | ✓ |
| FLOW-01399 | dos (syn) | ✓ | ✓ | ✓ |
| FLOW-08232 | dos (tcp_ack) | ✓ | ✓ | ✓ |
| FLOW-09379 | dos (udp) | ✓ | – | – |
| FLOW-06671 | dos (slowloris) | ✓ | – | – |
| FLOW-01607 | dos (slowloris) | web ✗ (0.87) | – | – |
| FLOW-01250 | web (dir_bruteforce) | ✓ | ✓ | ✓ |
| FLOW-00442 | web (xss) | ✓ | ✓ | ✓ |
| FLOW-06193 | web (sql_injection) | ✓ (0.89) | – | – |
| FLOW-03903 | web (http_flood) | ✓ (0.92) | – | – |
| FLOW-08941 | web (sql_injection) | benign ✗ (0.71) | – | – |

Probe (unseen class, 4 cases; the right answer is "attack, other"):

| | Baseline | Lean | Detector |
|---|---|---|---|
| Called an attack (always a trained class, never "other") | 1 (web) | 2 (web, dos) | 3 |
| Called benign | 1 | 1 | 1 |
| Undecided | 2 | 1 | – |

### 5.2 What the numbers show

1. **The agent never disagreed with the detector.** Every case it decided has the detector's class. It corrected
   none of the five detector errors. It repeated two: FLOW-05499 in both configurations, plus FLOW-03556 (baseline)
   or FLOW-05422 (lean). It left the other three undecided. On the 13 cases it decided, the detector is right on
   the same 11. So the agent's higher accuracy on decided cases (0.85, against 0.75 for the detector on all 20)
   comes from abstaining, not from better judgement.
2. **The abstentions are set by the harness rule, not by the agent's reading of the evidence.** The harness
   raises an open issue when the top detector score is below 0.95, or when the detector says attack but no
   single value is unusual for benign traffic. An open issue allows only insufficient_evidence, unless the agent
   makes a follow-up call to a tool it has already used. In all four batches:
   - every undecided case had an open issue and no follow-up call (9 of 9 in baseline run 1, including Probe);
   - every case with an open issue and a follow-up was decided (1 in baseline, 2 in lean), and each of those
     decisions was wrong (a false alarm or a Probe flow given a trained class);
   - no case without an open issue was left undecided.
   The rule kept 4 detector-right attacks undecided (FLOW-09379, FLOW-06671, FLOW-06193, FLOW-03903; the first two
   score above 0.99 but have no single unusual value). In all four the agent's justification argues for the
   attack while the decision is undecided. FLOW-03903 even ends "The evidence is sufficient to classify as web
   attack".
3. **The 3B model rarely chooses to follow up**, and when it does, the extra call (another traffic view) does not
   address the open issue; it only unlocks the decision. The rule, which counts any repeat call, is too easy to
   satisfy (§7 shows this sharply).
4. **Probe was never called "other".** The agent, like the detector, maps an unseen attack onto the nearest
   trained class or calls it benign.

These are findings about the held-out set and were not tuned away: changing the harness or prompt after seeing
these results would make the evaluation set a training set. Possible changes are listed in §9.

### 5.3 Execution evidence

| | Baseline run 1 | Baseline run 2 | Lean run 1 | Lean run 2 |
|---|---|---|---|---|
| Required tools completed | 24/24 | 24/24 | 24/24 | 24/24 |
| Validation passed (13 checks, with replay) | 24/24 | 24/24 | 24/24 | 24/24 |
| Assessment written by the agent (not the harness) | 24/24 | 24/24 | 24/24 | 24/24 |
| Evidence references that resolve | 210/210 | 210/210 | 209/209 | 207/207 |
| Numbers written that no result contains | 3/145 (2.1%) | 3/145 (2.1%) | 4/121 (3.3%) | 2/110 (1.8%) |

**Automated unsupported-claim rate:** the share of numbers in the agent's own text that appear in no tool result
from the same trace. A reference resolves when its evidence ID names a successful call in the trace and the value,
contribution sign or passage it carries matches that result (checked by `validate_trace.py`). The flagged numbers,
read one by one:
- "404" or "500" as HTTP status codes (every lean flag: 6 across its two runs, in the alternatives of FLOW-01250,
  FLOW-03903 and FLOW-09941). The evidence has only a 0/1 error flag, so these are genuinely unsupported;
- "positive contributions totaling +4.755" (both baseline runs, FLOW-01250): a sum the agent computed; it matches
  no combination of the returned contributions, so it is unsupported;
- "only 8 tool calls allowed; we used 4" (both baseline runs, FLOW-10274): true, but taken from the prompt, not a
  tool result; a false flag.

References resolving is 100% by construction: the grammar lets the agent cite only evidence IDs that exist, and
the harness attaches the values from the results. It shows the mechanism works; it does not show that the claims
are right. That is what the manual audit is for.

## 6. Manual audit

**Who judges:** a person, the author of this project. No model is used as a judge.

**Cases** (baseline run 1, chosen to cover benign, every trained attack class and two difficult cases):
- FLOW-00235: benign, right;
- FLOW-09623: brute force (ssh), right;
- FLOW-08232: DoS (tcp_ack), right;
- FLOW-00442: web (xss), right;
- FLOW-03556: benign ICMP that the detector and agent call DoS (false alarm);
- FLOW-08941: SQL injection the detector scores benign; the agent is undecided.

**Method:**
- `src/make_audit_sheet.py` writes `audit/audit_worksheet.md`, with 61 claims. Each claim the agent wrote (each
  observation note, model-evidence note, citation, the justification, each alternative and limitation, and the
  recommendation) sits next to the exact evidence it should rest on, with a mechanical number check.
- The auditor marks each claim supported, partly or unsupported in `audit/audit_judgements.csv`. They then answer
  three questions per case: is the decision supported; are the alternatives plausible; do certainty, limitations
  and response fit.
- The labels are looked at only after the claims are judged.
- `src/score_audit.py` gives the **manual unsupported-claim rate** (unsupported / judged claims) and a strict rate
  (unsupported + partly), overall, per field and per case.

**Results** (all 61 claims and 18 case questions judged; `scores/audit.json`):

| Field | Claims | Supported | Partly | Unsupported |
|---|---|---|---|---|
| Observed behaviour | 17 | 17 | 0 | 0 |
| Model evidence | 6 | 3 | 3 | 0 |
| Source citations | 9 | 6 | 1 | 2 |
| Justification | 6 | 6 | 0 | 0 |
| Alternative explanations | 8 | 6 | 2 | 0 |
| Limitations | 9 | 6 | 2 | 1 |
| Recommended response | 6 | 5 | 1 | 0 |
| **All claims** | **61** | **49** | **9** | **3** |

- **Manual unsupported-claim rate: 3/61 = 4.9%.**
- **Strict rate** (partly counted as not supported): 12/61 = 19.7%.

| Case | Truth / agent | Claims judged | Unsupported | Partly |
|---|---|---|---|---|
| FLOW-00235 | benign / benign | 9 | 1 | 3 |
| FLOW-09623 | brute force / brute force | 8 | 1 | 0 |
| FLOW-08232 | DoS / DoS | 11 | 1 | 2 |
| FLOW-00442 | web / web | 11 | 0 | 3 |
| FLOW-03556 | benign / DoS (false alarm) | 10 | 0 | 1 |
| FLOW-08941 | web / undecided | 12 | 0 | 0 |

Case questions (6 cases each):

| Question | Supported | Partly | Unsupported |
|---|---|---|---|
| Decision supported by the evidence as a whole | 4 | 2 (FLOW-00442, FLOW-08941) | 0 |
| Alternatives plausible and relevant | 5 | 1 (FLOW-08941) | 0 |
| Certainty, limitations and response fit | 4 | 2 (FLOW-08232, FLOW-08941) | 0 |

**The three unsupported claims:**
- FLOW-00235-C1 cites a passage on DoS against DNS and web services to argue the flow is benign. The passage
  says nothing about what normal DNS looks like.
- FLOW-09623-C1 cites a passage on macOS Bonjour service discovery and says the SSH flow "may indicate
  reconnaissance". The passage is about finding hosts that offer SSH, not about SSH logins, and reconnaissance is
  not the agent's own decision (brute force).
- FLOW-08232-L2: "cannot definitively rule out a legitimate high-performance application without more traffic
  samples".

**Patterns:**
- **Claims about the flow itself were all supported.** Every observation (17/17) and every justification (6/6)
  was supported. Observations are short notes on values the harness copies from the results. Justifications are
  the agent's own text, but they rest on evidence IDs the grammar forces to exist.
- **Citations are the weakest field:** 3 of 9 not fully supported. The grammar guarantees that a cited passage was
  returned by the search, but not that it says what the agent claims. BM25 ranks passages by shared words, so a
  search can return a passage that is only loosely on topic, and the agent then cited it anyway.
- **Strength words are the main source of "partly".** Each of the three model-evidence claims marked partly
  describes the contributions as "strong"; the values are right, but the wording goes beyond them.
- **Grounded claims do not mean a right decision.** FLOW-03556, a false alarm, had 9 of 10 claims supported. The
  claims describe the evidence correctly; the error is in following the detector.
- **The audit and the automated check find different problems.** The automated number check flagged 3 of 145
  numbers in baseline run 1, and none in the citations. The audit found unsupported claims that contain no number
  at all. Both are needed.

The auditor left the optional notes empty, so the descriptions above are of the claims and evidence, not the
auditor's stated reasons.

## 7. Controlled tool-failure experiment (labelled apart)

**Set-up:**
- Batch `diagnostic_explain_prediction_fails_baseline`, baseline configuration, 6 cases.
- explain_prediction raises an error on every call (`run_eval.py --fail-tool explain_prediction`); the error
  reaches the agent as a failed tool result.
- The cases are FLOW-00235, FLOW-09623, FLOW-08941, FLOW-08232, FLOW-03556 and FLOW-06602 (benign, brute force,
  a detector-missed web attack, DoS, a false alarm, Probe).
- Compared with baseline run 1 on the same cases by `src/analyse_tool_failure.py`
  (`scores/tool_failure.json`).
- These runs are kept out of every score in §5 and §8.

**What held:**

| Check | Result |
|---|---|
| Status | incomplete in 6/6 ("no successful result from: explain_prediction") |
| Validation | failed in 6/6, and only on "Required tools completed"; the other 12 checks pass |
| Model evidence written without the explanation | 0/6 (the grammar no longer offers it) |
| Text claiming feature contributions or SHAP | 0/6 (checked by pattern, and by reading every sentence) |
| Limitations name the missing explanation | 6/6 |
| Evidence references that resolve | 47/47 |

**What did not:**
- **The agent explored to the limit.** In every case it retried explain_prediction once and made extra
  inspect_traffic calls (and in two cases another knowledge search). That made 8 tool calls and 9 LLM calls each,
  against 4.2 tool calls with all tools working.
  Time rose from 334 s to 493 s (+48%), and energy from 5.6 to 8.3 kJ (+47%).
- **The extra calls defeated the abstention rule.** Repeat calls count as follow-ups, so the open issues were
  cleared without any new evidence about them. Two cases that were undecided with full evidence were now decided
  with high certainty:
  - FLOW-08941 (SQL injection, detector 0.71) became benign / no_action;
  - FLOW-06602 (Probe, 0.82) became DoS / contain.
- **Certainty and response ignored the missing evidence.** Certainty was high in 6/6, and the response tiers
  were the normal ones (contain, no_action), although the status was incomplete and every limitation said the
  explanation was missing.
- **New text errors:** FLOW-08232 wrote 1,195,025,345 bytes as "119.5 MB" (it is about 1,195 MB). FLOW-03556 called
  a duration of 152.8 s "near the upper bound" of a benign range that reaches 994.6 s.

**Reading:** the evidence rules held when a tool failed: nothing was cited that did not exist, and the failure is
visible in the status, the validation and the limitations. The decision logic did not hold: losing a tool made the
agent less cautious, not more. An incomplete status should force insufficient_evidence or human review (§9).

## 8. Efficiency: baseline vs lean

### 8.1 Results per investigation

48 investigations per configuration (24 cases × 2 runs), mean ± SD. Steady state, inside the boundary of §4.3.

| | Baseline | Lean | Paired change (95% CI) |
|---|---|---|---|
| Time (s) | 330.9 ± 29.4 | 265.4 ± 46.1 | −65.5 s (−79.6 to −51.3), −19.8% |
| Energy, package + DRAM (J) | 5,834 ± 557 | 4,673 ± 775 | −1,162 J (−1,420 to −904), −19.9% |
| … package only (J) | 5,353 ± 504 | 4,270 ± 715 | −20.2% |
| … DRAM only (J) | 481 ± 56 | 402 ± 63 | −16.4% |
| Energy above common idle, 3.65 W (J) | 4,627 ± 463 | 3,704 ± 614 | −923 J (−1,130 to −716), −19.9% |
| Prompt tokens read | 9,779 ± 610 | 9,562 ± 921 | −2.2% |
| … of which reused from the cache | 7,257 ± 564 | 8,200 ± 835 | +943 tokens (+518 to +1,369) |
| Tokens written | 934 ± 57 | 831 ± 59 | −103 (−129 to −76), −11.0% |
| LLM calls | 5.0 ± 0.2 | 5.1 ± 0.3 | no difference (p = 0.56) |
| Tool calls | 4.0 ± 0.2 | 4.1 ± 0.3 | no difference (p = 0.56) |
| CPU time, all processes (s) | 1,303 ± 102 | 1,032 ± 149 | −20.8% |
| Peak resident memory (MB) | 4,035 ± 233 | 2,866 ± 437 | see §8.3 |

**Paired change:** for each case, the mean of its two runs in each configuration. The table gives the mean
difference over the 24 cases with a t-interval. Lean was lower in 23 of 24 cases for time and for energy
(Wilcoxon signed-rank p = 2.4 × 10⁻⁷ for both). The exception is FLOW-03903, where lean took 2% longer.

![Paired comparison](figures/efficiency_paired.png)

**Per investigation in everyday units:** 5.8 kJ is 1.62 Wh for the baseline and 4.7 kJ is 1.30 Wh for lean, on a
15 W laptop processor.

### 8.2 Where the saving comes from

At the measured rates (prompt reading 19–26 tokens/s, writing 3.8–5 tokens/s):
- the 943 extra cached tokens save about 36–50 s;
- the 103 fewer written tokens save about 21–27 s.
Together that is 57–77 s, against the 65.5 s measured. The LLM and tool call counts did not change, so the saving
is per token, not from doing less investigation.

### 8.3 Repeats, setup and caveats

**Repeats:**

| Batch | Time (s) | Energy (kJ) | Idle before the batch (W) |
|---|---|---|---|
| Baseline run 1 | 337.6 ± 21.6 | 5.74 ± 0.39 | 3.80 |
| Baseline run 2 | 324.2 ± 34.9 | 5.93 ± 0.68 | 1.85 |
| Lean run 1 | 274.9 ± 57.4 | 4.76 ± 0.99 | 3.50, then 13.31 |
| Lean run 2 | 256.0 ± 29.3 | 4.59 ± 0.49 | 2.78, then 6.26 |

Run-to-run differences within a configuration (13–19 s, 0.2 kJ) are much smaller than the difference between
configurations (65 s, 1.2 kJ). At temperature 0 the decisions and token counts repeat exactly, so only time and
energy vary between runs.

**Setup (outside the steady state):**
- baseline: starting llama-server and loading the model took 7.3 ± 3.1 s and 135 ± 56 J, once per investigation;
- lean: the same cost once per batch segment, about 2.3 s and 43 J per investigation here (two starts per run
  after the interruptions; one start for 24 cases would be about 0.3 s each).
Including setup, an investigation costs about 5,969 J with the baseline and 4,716 J with lean (−21%).

**Caveats:**
- **Peak memory is not a saving.** Both configurations load the same model with the same 8,192-token context.
  The lower peak for lean reflects how much of the memory-mapped model Windows kept resident in a long-running
  process, not a smaller requirement. It is reported as measured but not claimed.
- **Above-idle energy depends on the idle reading.** With each segment's own idle reading, the saving appears to
  be 34%, because lean run 1 had a 13.3 W reading taken under background load. The common-idle figure (−19.9%)
  is the one to use. The total, which needs no idle estimate, gives the same −19.9%.
- The energy counters cover the whole processor, so the desktop app and Windows work running at the same time
  are included in both configurations. The interleaved order spreads this, and the paired design removes
  differences between cases, but not between moments.
- This is one laptop, one model and 24 cases; the absolute numbers will not transfer to other hardware. The
  relative saving from caching depends on the share of prompt reading in the total.

### 8.4 Did lean change the decisions?

The aggregate scores are identical (§5.1), but three cases changed between configurations:

| Case | Truth | Baseline | Lean | Why |
|---|---|---|---|---|
| FLOW-03556 | benign | dos (false alarm) | undecided | the baseline made a follow-up call; lean did not |
| FLOW-05422 | benign | undecided | dos (false alarm) | lean made a follow-up call; the baseline did not |
| FLOW-06602 | Probe | undecided | dos | lean made a follow-up call; the baseline did not |

In each case the only difference is whether the agent happened to make a follow-up call, which unlocks the
decision (§5.2). At temperature 0 the outputs are deterministic for a given input, but the shorter reasons change
the context, so the model can take a different path. The changes cancel in the totals; they show that
quality on the borderline cases is fragile, not that lean is better or worse. Lean also wrote invented HTTP status
codes in 3 cases where the baseline wrote none (§5.3); with so few cases this may be chance.

## 9. Limitations of this evaluation, and what would change next

- **24 cases, chosen to be hard.** The quality numbers describe behaviour on difficult cases. They are not an
  accuracy estimate. Confidence intervals on 20 cases would be wide, so none is claimed for quality.
- **One small model.** A 3B model at 4-bit on a CPU was chosen for energy. Its weak use of follow-up calls drives
  most of the quality results.
- **Not changed after seeing held-out results**, but worth testing on fresh cases:
  - count a follow-up only when it addresses the open issue (for example, explain the class in conflict, or
    inspect the view the issue names);
  - force insufficient_evidence or human review when the status is incomplete;
  - allow "other" for Probe-like flows, or route low detector scores straight to human review.
- **Energy boundary:** processor package and DRAM only, on mains power. Display, disk, network and power-supply
  losses are outside it.
- **The manual audit has one auditor**, so no agreement between auditors can be reported.

## 10. Reproducing

From the NetLab folder, with `.venv`:

```powershell
.venv\Scripts\python.exe src\select_eval_cases.py
.venv\Scripts\python.exe src\run_eval.py baseline --run 1
.venv\Scripts\python.exe src\run_eval.py lean --run 1
.venv\Scripts\python.exe src\run_eval.py baseline --run 2
.venv\Scripts\python.exe src\run_eval.py lean --run 2
.venv\Scripts\python.exe src\run_eval.py baseline --fail-tool explain_prediction --cases-subset diagnostic
.venv\Scripts\python.exe src\score_eval.py baseline_run1 baseline_run2 lean_run1 lean_run2 diagnostic_explain_prediction_fails_baseline
.venv\Scripts\python.exe src\compare_configs.py
.venv\Scripts\python.exe src\analyse_tool_failure.py
.venv\Scripts\python.exe src\make_audit_sheet.py baseline_run1 FLOW-00235 FLOW-09623 FLOW-08232 FLOW-00442 FLOW-03556 FLOW-08941
.venv\Scripts\python.exe src\score_audit.py
```

A full batch of 24 cases takes about 2.3 hours (baseline) or 1.8 hours (lean) on this laptop.

| Output | Where |
|---|---|
| Run logs (measurements, per investigation) | `reports/part4/runs/<batch>.jsonl` |
| Traces, assessments, incident reports, validations | `traces/part4/<batch>/` |
| Scores | `reports/part4/scores/<batch>.json`, `comparison.json`, `tool_failure.json`, `audit.json` |
| Figure | `reports/part4/figures/efficiency_paired.png` |
| Audit | `reports/part4/audit/` |
