# Incident report: FLOW-00442

**Decision: Attack (web).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-00442 |
| Decision | attack |
| Suspected class | web |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | web, score 0.9873 (classifier output, not the certainty of this assessment) |
| Investigation | INV-f5fa14377bab, completed, assessment written by agent |
| Finished | 2026-12-18T03:09:53.210+00:00 |

## Decision justification

The detector predicted 'web' with high confidence (0.9873), and SHAP analysis shows features supporting web classification (http_status_error, is_GET_mthd) outweigh opposing features. The observed behavior aligns with web application attack characteristics.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts web with score 0.9873 (classifier output, not the certainty of this assessment).
2. [E1] http_status_error = 1 (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-00442. *Agent: value 1 indicates an HTTP error response, which is unusual and may indicate an attack*
3. [E1] http_trans_depth = 2 (benign reference: 98% of benign flows: 0 to 1, median 0; unusual). Records: FLOW-00442. *Agent: value 2 suggests deeper HTTP interaction, which is more typical of web application attacks*
4. [E3] Explanation of class web on the web logit (before softmax); positive supports web, negative opposes it: supporting http_status_error = 1 (+2.286), is_GET_mthd = 1 (+1.269); opposing files_total_bytes = 274 (-1.199). *Agent: Detector classified as web due to HTTP error and GET method features, which are indicative of web application attacks*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1499.002-P2** [E4]: MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description. https://attack.mitre.org/techniques/T1499/002/
  *Agent: Describes HTTP flood attacks which involve repeated requests; the presence of http_status_error may align with such attempts*
- **OWASP-XSS-P6** [E4]: OWASP Cross Site Scripting (XSS), Reflected and Stored XSS Attacks. https://community.owasp.org/attacks/xss/
  *Agent: Explains reflected XSS attacks; http_trans_depth and error responses could be related to injection attempts*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9873 for web (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- files_total_bytes = 274 opposes web (contribution -1.199)

**Alternative explanations**

- The flow could be benign if the http_status_error is due to legitimate server errors (e.g., malformed request). However, the presence of http_trans_depth=2 and error count suggests malicious probing.

**Limitations**

- The detector is trained on limited data; it may misclassify novel attack patterns.
- Insufficient evidence on whether the error is intentional or accidental.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for further signs of web application attack (e.g., repeated requests, unusual payload sizes). If confirmed, apply containment: limit traffic to the source IP and block the connection.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-59ce4d3d | inspect_traffic | case_id=FLOW-00442, focus=overview | ok | 0.015 | 73863d0cb6e7f76a… |
| E2 | CALL-f8a5bafa | run_detector | case_id=FLOW-00442 | ok | 0.016 | e414a7c5fa55672c… |
| E3 | CALL-51eab0f6 | explain_prediction | case_id=FLOW-00442, target_class=None, top_k=3 | ok | 0.016 | 1fc982c0bdb3baf3… |
| E4 | CALL-c1cc6ec5 | retrieve_knowledge | query=web application attack detection http status error, top_k=2 | ok | 0.0 | 0d71d14df6e8bc01… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10384 tokens, 269.64 s.
- Trace: `traces/part4/lean_run2/FLOW-00442_INV-f5fa14377bab.jsonl` (SHA-256 b71d44c9e3a05c71…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
