# Incident report: FLOW-03903

**Decision: Insufficient evidence.** Severity undetermined, certainty low. Response tier: human review.

| | |
|---|---|
| Case | FLOW-03903 |
| Decision | insufficient_evidence |
| Suspected class | none |
| Severity | undetermined |
| Certainty of this assessment | low |
| Detector output | web, score 0.9174 (classifier output, not the certainty of this assessment) |
| Investigation | INV-2fc8ef5e64e4, completed, assessment written by agent |
| Finished | 2026-12-17T15:38:55.452+00:00 |

## Decision justification

The flow shows an HTTP error status (http_status_error=1) which is unusual in benign flows (0.0% in benign flows). The detector classified it as 'web' with high confidence (0.917). The explanation shows that http_status_error supports the web class, while hist_src_reset opposes it. The evidence is sufficient to classify as web attack.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts web with score 0.9174 (classifier output, not the certainty of this assessment).
2. [E1] http_status_error = 1 (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-03903. *Agent: Value 1 indicates an HTTP error status, which is unusual in benign flows (0.0% in benign flows)*
3. [E1] duration = 0.1005 (benign reference: 98% of benign flows: 0 to 994.6, median 2.171; within it). Records: FLOW-03903. *Agent: Short duration (0.1005 seconds) is within benign reference range*
4. [E3] Explanation of class web on the web logit (before softmax); positive supports web, negative opposes it: supporting http_status_error = 1 (+2.286), duration = 0.1005 (+1.528); opposing hist_src_reset = 1 (-2.532). *Agent: Detector's SHAP values show that http_status_error and duration support the 'web' class, while hist_src_reset opposes it.*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1499.002-P2** [E4]: MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description. https://attack.mitre.org/techniques/T1499/002/
  *Agent: Describes HTTP flood attacks which may involve error responses, but does not directly match the observed http_status_error=1.*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9174 for web (E2) is the classifier's output. The assessment certainty, low, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- Harness note: the top detector score is only 0.92.

**Alternative explanations**

- The flow could be benign if the http_status_error=1 is due to client-side error (e.g., invalid request) and not an attack.
- The flow could be a legitimate web application error response.

**Limitations**

- We lack detailed payload or request/response content to confirm if the error is due to injection or brute force.
- The detector's score is high but not perfect; weak evidence may exist.

## Recommended response

**Policy (human review):** An analyst reviews the case before any action. No automatic containment.

**Agent's suggested steps:** Request additional context such as full HTTP request/response details or payload analysis to confirm if the error is benign or indicative of a web attack.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-ff8410da | inspect_traffic | case_id=FLOW-03903, focus=overview | ok | 0.031 | 011dea6f8497ba57… |
| E2 | CALL-8474d388 | run_detector | case_id=FLOW-03903 | ok | 0.032 | 72be67f41c75ea71… |
| E3 | CALL-f1387a30 | explain_prediction | case_id=FLOW-03903, target_class=None, top_k=3 | ok | 0.016 | 33eb849a664c724a… |
| E4 | CALL-122df010 | retrieve_knowledge | query=http_status_error web attack, top_k=3 | ok | 0.0 | 69f63702caaf4f82… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10633 tokens, 316.27 s.
- Trace: `traces/part4/baseline_run2/FLOW-03903_INV-2fc8ef5e64e4.jsonl` (SHA-256 6433af401dcf965d…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
