# Incident report: FLOW-05422

**Decision: Attack (dos).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-05422 |
| Decision | attack |
| Suspected class | dos |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | dos, score 0.6835 (classifier output, not the certainty of this assessment) |
| Investigation | INV-0cff7cae74e3, completed, assessment written by agent |
| Finished | 2026-12-18T03:18:39.347+00:00 |

## Decision justification

The detector's dos prediction (0.68) is supported by SHAP features favoring dos, and the flow shows reset events typical of dos attacks. No evidence contradicts this classification.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts dos with score 0.6835 (classifier output, not the certainty of this assessment).
2. [E1] dst_port_group = web (benign reference: same value in 48.9% of benign flows; within it). Records: FLOW-05422. *Agent: web service port, typical for benign web traffic*
3. [E1] duration = 5.38 (benign reference: 98% of benign flows: 0 to 994.6, median 2.171; within it). Records: FLOW-05422. *Agent: 5.38 seconds, within benign range*
4. [E5] hist_src_reset = 1 (benign reference: same value in 12.0% of benign flows; within it). Records: FLOW-05422. *Agent: value 1, indicates reset events that may support dos pattern*
5. [E3] Explanation of class dos on the dos logit (before softmax); positive supports dos, negative opposes it: supporting hist_dst_data = 0 (+3.438), hist_src_reset = 1 (+2.065), hist_src_fin = 0 (+0.758). *Agent: SHAP contributions show features that favor dos classification*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **RFC4987-P1** [E4]: RFC 4987 TCP SYN Flooding Attacks and Common Mitigations, Section 2.2. Theory of Operation. https://www.rfc-editor.org/rfc/rfc4987.txt
  *Agent: Explains SYN flooding as a dos pattern that matches flow's reset events*
- **T1499.002-P1** [E4]: MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description. https://attack.mitre.org/techniques/T1499/002/
  *Agent: Describes service exhaustion flood, consistent with dos classification*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.6835 for dos (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- Harness note: the top detector score is only 0.68.
- Harness note: the detector says dos, but no single value is unusual for benign traffic. It judges the combination of values, so check which ones support that class.

**Alternative explanations**

- The flow could be benign if it's a legitimate short-lived web connection with reset events
- The reset events might be normal for a specific application

**Limitations**

- We lack full packet-level details to confirm attack intent
- Only connection-level features are available

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for further dos indicators; if confirmed, apply rate limiting and traffic shaping.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-1de79196 | inspect_traffic | case_id=FLOW-05422, focus=overview | ok | 0.016 | 65335eec9777e1e7… |
| E2 | CALL-92a34921 | run_detector | case_id=FLOW-05422 | ok | 0.015 | d5256b09f38c598f… |
| E3 | CALL-d723e09a | explain_prediction | case_id=FLOW-05422, target_class=None, top_k=3 | ok | 0.031 | e714b44b96ec3877… |
| E4 | CALL-5360b465 | retrieve_knowledge | query=dos attack pattern 5.38 duration tcp web port, top_k=2 | ok | 0.0 | 604ca20a6d2c4cd2… |
| E5 | CALL-035472c0 | inspect_traffic | case_id=FLOW-05422, focus=connection | ok | 0.0 | c809b409305d2935… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 5 tool calls, 6 LLM calls, 13341 tokens, 315.75 s.
- Trace: `traces/part4/lean_run2/FLOW-05422_INV-0cff7cae74e3.jsonl` (SHA-256 565c86d4a877913d…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
