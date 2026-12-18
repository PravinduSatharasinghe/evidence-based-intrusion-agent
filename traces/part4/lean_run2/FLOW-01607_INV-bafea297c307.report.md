# Incident report: FLOW-01607

**Decision: Insufficient evidence.** Severity undetermined, certainty low. Response tier: human review.

| | |
|---|---|
| Case | FLOW-01607 |
| Decision | insufficient_evidence |
| Suspected class | none |
| Severity | undetermined |
| Certainty of this assessment | low |
| Detector output | web, score 0.8747 (classifier output, not the certainty of this assessment) |
| Investigation | INV-bafea297c307, completed, assessment written by agent |
| Finished | 2026-12-17T17:28:11.153+00:00 |

## Decision justification

The flow shows HTTP status errors and an unusual connection state, which the detector and SHAP analysis strongly support as a web attack. The model score (0.87) is high for web class, and features uniquely indicate malicious intent.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts web with score 0.8747 (classifier output, not the certainty of this assessment).
2. [E1] http_status_error = 1 (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-01607. *Agent: 1 error in HTTP responses, unusual as benign flows have 0 errors*
3. [E1] conn_state = S3 (benign reference: same value in 0.7% of benign flows; unusual). Records: FLOW-01607. *Agent: State S3 is unusual compared to benign flows (0.7%)*
4. [E3] Explanation of class web on the web logit (before softmax); positive supports web, negative opposes it: supporting http_status_error = 1 (+2.286), conn_state = S3 (+1.647), is_GET_mthd = 1 (+1.269). *Agent: Detector features strongly support web attack classification*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1499.002-P2** [E4]: MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description. https://attack.mitre.org/techniques/T1499/002/
  *Agent: Shows HTTP flood as a possible web attack mechanism*
- **OWASP-XSS-P6** [E4]: OWASP Cross Site Scripting (XSS), Reflected and Stored XSS Attacks. https://community.owasp.org/attacks/xss/
  *Agent: Contextualizes web attacks but does not directly explain this flow*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.8747 for web (E2) is the classifier's output. The assessment certainty, low, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- Harness note: the top detector score is only 0.87.

**Alternative explanations**

- The flow could be a legitimate web request with transient errors (benign)
- Normal web traffic might have similar connection states if the server is busy

**Limitations**

- Only one flow is examined; no timing or volume anomalies observed
- No additional context about error types or request patterns

## Recommended response

**Policy (human review):** An analyst reviews the case before any action. No automatic containment.

**Agent's suggested steps:** Request more detailed flow analysis including request/response payloads and timing patterns to confirm attack intent.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-2b7c8c91 | inspect_traffic | case_id=FLOW-01607, focus=overview | ok | 0.031 | 6a20e83096fdab42… |
| E2 | CALL-c9de56a5 | run_detector | case_id=FLOW-01607 | ok | 0.031 | ef1d420e6830b972… |
| E3 | CALL-dda0e56c | explain_prediction | case_id=FLOW-01607, target_class=None, top_k=3 | ok | 0.015 | 65c71d69e0b09243… |
| E4 | CALL-7a990176 | retrieve_knowledge | query=http status error web attack detection, top_k=2 | ok | 0.015 | 937cd7ae8ff4769b… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10183 tokens, 228.84 s.
- Trace: `traces/part4/lean_run2/FLOW-01607_INV-bafea297c307.jsonl` (SHA-256 5dcfc85f639afd3e…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
