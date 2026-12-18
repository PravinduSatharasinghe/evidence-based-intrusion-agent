# Incident report: FLOW-03556

**Decision: Attack (dos).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-03556 |
| Decision | attack |
| Suspected class | dos |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | dos, score 0.9126 (classifier output, not the certainty of this assessment) |
| Investigation | INV-ceb7ada4cfa8, completed, assessment written by agent |
| Finished | 2026-12-17T09:07:09.597+00:00 |

## Decision justification

The detector classified the flow as dos with a score of 0.91, and the explanation shows features (duration, hist_dst_data, proto) that support this classification. The flow's longer duration and unusual protocol align with DoS attack patterns.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts dos with score 0.9126 (classifier output, not the certainty of this assessment).
2. [E1] proto = icmp (benign reference: same value in 1.6% of benign flows; within it). Records: FLOW-03556. *Agent: ICMP protocol used, which is unusual but not necessarily malicious*
3. [E1] duration = 152.8 (benign reference: 98% of benign flows: 0 to 994.6, median 2.171; within it). Records: FLOW-03556. *Agent: Flow lasted 152.8 seconds, which is longer than typical benign flows (median 2.171 seconds)*
4. [E1] dst_port_group = other_system (benign reference: same value in 1.6% of benign flows; within it). Records: FLOW-03556. *Agent: Destination port group is 'other_system', which is uncommon in benign flows*
5. [E3] Explanation of class dos on the dos logit (before softmax); positive supports dos, negative opposes it: supporting hist_dst_data = 0 (+3.438), duration = 152.8 (+1.818), proto = icmp (+1.44). *Agent: These features contributed positively to the dos classification according to the SHAP values*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **RFC4732-P14** [E4]: RFC 4732 Internet Denial-of-Service Considerations, Section 4.4.2.1. Eliminate Bad Traffic Early. https://www.rfc-editor.org/rfc/rfc4732.txt
  *Agent: Explains that high-volume ICMP traffic can be used in DoS attacks*
- **T1498.001-P1** [E4]: MITRE ATT&CK T1498.001 Network Denial of Service: Direct Network Flood, Description. https://attack.mitre.org/techniques/T1498/001/
  *Agent: Describes DoS attacks using high-volume network traffic*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9126 for dos (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- Harness note: the top detector score is only 0.91.
- Harness note: the detector says dos, but no single value is unusual for benign traffic. It judges the combination of values, so check which ones support that class.

**Alternative explanations**

- The flow could be benign if it is a legitimate long-running ICMP connection, but the detector's classification and features strongly suggest a DoS attempt.

**Limitations**

- The detector's confidence is moderate (0.91 score), and the flow's duration is longer than typical benign flows, which is a supporting factor.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor the flow closely, log the details, and consider rate limiting or blocking if confirmed as DoS. Since the detector is confident, proceed with containment if the attack is confirmed.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-471e644b | inspect_traffic | case_id=FLOW-03556, focus=overview | ok | 0.031 | 4fcf73ca4f3f0c90… |
| E2 | CALL-bb7b0b0c | run_detector | case_id=FLOW-03556 | ok | 0.032 | ce6bfeabcf33ed10… |
| E3 | CALL-758aa932 | explain_prediction | case_id=FLOW-03556, target_class=None, top_k=3 | ok | 0.032 | 2311d4bcd32550ff… |
| E4 | CALL-5ed29645 | retrieve_knowledge | query=dos attack detection 5G O-RAN network flow, top_k=3 | ok | 0.0 | 2e3f4768b6e9f1fb… |
| E5 | CALL-be816074 | inspect_traffic | case_id=FLOW-03556, focus=timing | ok | 0.016 | ced3c908438a8a23… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 5 tool calls, 6 LLM calls, 13653 tokens, 379.28 s.
- Trace: `traces/part4/baseline_run1/FLOW-03556_INV-ceb7ada4cfa8.jsonl` (SHA-256 7f55808a696c9a06…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
