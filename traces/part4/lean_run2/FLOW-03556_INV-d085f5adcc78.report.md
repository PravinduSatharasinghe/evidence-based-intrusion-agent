# Incident report: FLOW-03556

**Decision: Insufficient evidence.** Severity undetermined, certainty low. Response tier: human review.

| | |
|---|---|
| Case | FLOW-03556 |
| Decision | insufficient_evidence |
| Suspected class | none |
| Severity | undetermined |
| Certainty of this assessment | low |
| Detector output | dos, score 0.9126 (classifier output, not the certainty of this assessment) |
| Investigation | INV-d085f5adcc78, completed, assessment written by agent |
| Finished | 2026-12-18T03:41:26.708+00:00 |

## Decision justification

The detector classified as dos with high confidence (0.91 score) and SHAP contributions (duration, ICMP, high dst_data) align with DoS characteristics described in knowledge passages.

Rests on: E1 (inspect_traffic), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts dos with score 0.9126 (classifier output, not the certainty of this assessment).
2. [E1] proto = icmp (benign reference: same value in 1.6% of benign flows; within it). Records: FLOW-03556. *Agent: ICMP protocol used, which is unusual but not inherently malicious*
3. [E1] duration = 152.8 (benign reference: 98% of benign flows: 0 to 994.6, median 2.171; within it). Records: FLOW-03556. *Agent: Flow lasted 152.8 seconds, which is longer than typical benign flows (median 2.171 seconds)*
4. [E1] dst_port_group = other_system (benign reference: same value in 1.6% of benign flows; within it). Records: FLOW-03556. *Agent: Destination port group is 'other_system', which is uncommon but not definitive*
5. [E3] Explanation of class dos on the dos logit (before softmax); positive supports dos, negative opposes it: supporting hist_dst_data = 0 (+3.438), duration = 152.8 (+1.818), proto = icmp (+1.44). *Agent: SHAP values show features that strongly support dos classification*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1498.001-P1** [E4]: MITRE ATT&CK T1498.001 Network Denial of Service: Direct Network Flood, Description. https://attack.mitre.org/techniques/T1498/001/
  *Agent: Explains that high-volume ICMP traffic can cause DoS, matching the flow's duration and protocol*
- **RFC4732-P10** [E4]: RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links. https://www.rfc-editor.org/rfc/rfc4732.txt
  *Agent: Describes flooding attacks that match the flow's long duration*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9126 for dos (E2) is the classifier's output. The assessment certainty, low, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- Harness note: the top detector score is only 0.91.
- Harness note: the detector says dos, but no single value is unusual for benign traffic. It judges the combination of values, so check which ones support that class.

**Alternative explanations**

- The flow could be benign if it's a legitimate ICMP ping with normal duration
- The flow might be a test of network path latency rather than an attack

**Limitations**

- No evidence of abnormal packet count or payload size that would confirm DoS
- Only one flow observed; cannot assess repeated behavior

## Recommended response

**Policy (human review):** An analyst reviews the case before any action. No automatic containment.

**Agent's suggested steps:** Request additional flows or packet captures to verify if the pattern persists, or analyze more detailed traffic metrics.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-c4f9bc25 | inspect_traffic | case_id=FLOW-03556, focus=overview | ok | 0.032 | 4fcf73ca4f3f0c90… |
| E2 | CALL-92a01692 | run_detector | case_id=FLOW-03556 | ok | 0.031 | ce6bfeabcf33ed10… |
| E3 | CALL-39451609 | explain_prediction | case_id=FLOW-03556, target_class=None, top_k=3 | ok | 0.031 | 2311d4bcd32550ff… |
| E4 | CALL-0b64f5c8 | retrieve_knowledge | query=dos attack characteristics icmp duration, top_k=2 | ok | 0.0 | 2547cfbb88a84a5e… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10121 tokens, 269.06 s.
- Trace: `traces/part4/lean_run2/FLOW-03556_INV-d085f5adcc78.jsonl` (SHA-256 8795797583579d8a…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
