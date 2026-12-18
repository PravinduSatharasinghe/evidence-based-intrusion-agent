# Incident report: FLOW-07232

**Decision: Attack (web).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-07232 |
| Decision | attack |
| Suspected class | web |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | web, score 0.986 (classifier output, not the certainty of this assessment) |
| Investigation | INV-bb981f0ccad5, completed, assessment written by agent |
| Finished | 2026-12-17T16:11:33.776+00:00 |

## Decision justification

The flow shows HTTP error behavior (http_status_error=1) which is unusual compared to benign flows (0.0% error rate). Detector classifies as web attack with 0.986 confidence, and explanation confirms strong support from this feature.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts web with score 0.986 (classifier output, not the certainty of this assessment).
2. [E1] http_status_error = 1 (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-07232. *Agent: value 1, which is unusual (0.0% benign reference), indicating HTTP error responses*
3. [E1] duration = 0.1599 (benign reference: 98% of benign flows: 0 to 994.6, median 2.171; within it). Records: FLOW-07232. *Agent: 0.1599 seconds, within benign range*
4. [E1] conn_state = SF (benign reference: same value in 65.6% of benign flows; within it). Records: FLOW-07232. *Agent: SF (session established), typical for HTTP interactions*
5. [E3] Explanation of class web on the web logit (before softmax); positive supports web, negative opposes it: supporting http_status_error = 1 (+2.286), duration = 0.1599 (+1.485), is_file_transfered = 1 (+1.053). *Agent: Detector's SHAP values show strong positive contributions (2.286, 1.485, 1.053) favoring web class over benign*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1499.002-P2** [E4]: MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description. https://attack.mitre.org/techniques/T1499/002/
  *Agent: Shows HTTP flood attacks use request volume to overwhelm service, consistent with web attack pattern*
- **OWASP-XSS-P6** [E4]: OWASP Cross Site Scripting (XSS), Reflected and Stored XSS Attacks. https://community.owasp.org/attacks/xss/
  *Agent: Describes reflected XSS where error messages contain injected code, matching http_status_error anomaly*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.986 for web (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- None found by the checks.

**Alternative explanations**

- Benign: Normal HTTP error responses from legitimate client-side issues (e.g., malformed request)
- Insufficient evidence: Could be mislabeled benign if error is from client error handling

**Limitations**

- Cannot definitively rule out client-side error without more context
- Only one anomalous feature detected; other flows may have multiple indicators

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for further signs of web attack (e.g., repeated error patterns, unusual request timing). If confirmed attack, apply rate limiting and inspect for injection attempts.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-a5775f48 | inspect_traffic | case_id=FLOW-07232, focus=overview | ok | 0.015 | ebd211be13632e27… |
| E2 | CALL-3cf1afae | run_detector | case_id=FLOW-07232 | ok | 0.016 | 9c190fdfcdd5e0bd… |
| E3 | CALL-32567110 | explain_prediction | case_id=FLOW-07232, target_class=None, top_k=3 | ok | 0.0 | 1589d7ec6ec94918… |
| E4 | CALL-3c09beba | retrieve_knowledge | query=web attack detection http_status_error dos patterns, top_k=3 | ok | 0.0 | d14df06c56509f9d… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10663 tokens, 326.59 s.
- Trace: `traces/part4/baseline_run2/FLOW-07232_INV-bb981f0ccad5.jsonl` (SHA-256 95fac10d12acc11d…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
