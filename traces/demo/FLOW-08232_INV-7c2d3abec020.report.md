# Incident report: FLOW-08232

**Decision: Attack (dos).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-08232 |
| Decision | attack |
| Suspected class | dos |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | dos, score 0.9995 (classifier output, not the certainty of this assessment) |
| Investigation | INV-7c2d3abec020, completed, assessment written by agent |
| Finished | 2026-12-18T16:05:37.568+00:00 |

## Decision justification

The flow exhibits multiple unusual features (unusual conn_state, extremely high byte rates per packet, and high byte totals) that align with DoS attack patterns, and the detector (99.95% confidence) classifies it as dos. The explanation shows specific features (hist_dst_data, conn_state, hist_src_fin) that strongly support this classification.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts dos with score 0.9995 (classifier output, not the certainty of this assessment).
2. [E1] conn_state = RSTRH (benign reference: same value in 0.2% of benign flows; unusual). Records: FLOW-08232. *Agent: RSTRH state is unusual (0.2% in benign flows vs 98% typical), supporting dos classification*
3. [E1] src_bytes = 1195025345 (benign reference: 98% of benign flows: 0 to 859100, median 80; unusual). Records: FLOW-08232. *Agent: 1195025345 bytes (unusual: 98% benign flows use ≤859100 bytes, median 80 bytes)*
4. [E1] src_bytes_per_pkt = 119500000 (benign reference: 98% of benign flows: 0 to 1250, median 40; unusual). Records: FLOW-08232. *Agent: 119500000 bytes/packet (unusual: 98% benign flows use ≤1250 bytes/packet, median 40)*
5. [E3] Explanation of class dos on the dos logit (before softmax); positive supports dos, negative opposes it: supporting hist_dst_data = 0 (+3.438), conn_state = RSTRH (+1.898), hist_src_fin = 0 (+0.758). *Agent: SHAP values show positive contributions (3.438, 1.898, 0.758) that strongly support dos classification*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **RFC4732-P10** [E4]: RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links. https://www.rfc-editor.org/rfc/rfc4732.txt
  *Agent: Explains link congestion DoS, matching the high byte rates and unusual state in the flow*
- **RFC4732-P12** [E4]: RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links. https://www.rfc-editor.org/rfc/rfc4732.txt
  *Agent: Shows how excessive traffic can prevent remote access, consistent with the flow's characteristics*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9995 for dos (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- None found by the checks.

**Alternative explanations**

- The flow could be benign if it's a legitimate high-throughput application, but the conn_state (RSTRH) and extremely high byte rates per packet (119500000, 2377000) are atypical for benign flows, and 5

**Limitations**

- Limited to the evidence from the tools; no additional context from the testbed
- Cannot definitively rule out a legitimate high-performance application without more traffic samples

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor the flow for impact (packet loss, latency) and if confirmed as DoS, implement rate limiting and traffic shaping on the interface; if benign, continue normal monitoring.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-0c8c6eb6 | inspect_traffic | case_id=FLOW-08232, focus=overview | ok | 0.062 | 9ffc2d2142251d2b… |
| E2 | CALL-58377067 | run_detector | case_id=FLOW-08232 | ok | 0.281 | 998dd2469016d4ff… |
| E3 | CALL-4a96b3dc | explain_prediction | case_id=FLOW-08232, target_class=None, top_k=3 | ok | 0.031 | 67a092bac27424f8… |
| E4 | CALL-b6f92059 | retrieve_knowledge | query=dos attack patterns 5G O-RAN testbed, top_k=3 | ok | 0.0 | cc47fbb199bdbf92… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: 74f8a5bfc3969595…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10876 tokens, 372.78 s.
- Trace: `traces/demo/FLOW-08232_INV-7c2d3abec020.jsonl` (SHA-256 59ce862a63cd7074…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
