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
| Investigation | INV-094fedb6cacc, completed, assessment written by agent |
| Finished | 2026-12-17T08:24:20.966+00:00 |

## Decision justification

The flow shows HTTP error responses (http_status_error=1) and deeper HTTP interaction (http_trans_depth=2), which are indicative of web application attacks. The intrusion detector classified it as web with 98.73% confidence, and the explanation shows strong features supporting web attack.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts web with score 0.9873 (classifier output, not the certainty of this assessment).
2. [E1] http_trans_depth = 2 (benign reference: 98% of benign flows: 0 to 1, median 0; unusual). Records: FLOW-00442. *Agent: value 2, unusual true, indicates deeper HTTP interaction than typical benign flows*
3. [E1] http_status_error = 1 (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-00442. *Agent: value 1, unusual true, indicates HTTP error responses that are typical of web attacks*
4. [E1] conn_state = SF (benign reference: same value in 65.6% of benign flows; within it). Records: FLOW-00442. *Agent: SF (session established), normal for HTTP flows*
5. [E3] Explanation of class web on the web logit (before softmax); positive supports web, negative opposes it: supporting http_status_error = 1 (+2.286), is_GET_mthd = 1 (+1.269); opposing files_total_bytes = 274 (-1.199). *Agent: Detector's SHAP values show strong support for web attack (positive contributions) and weak opposition from files_total_bytes*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **OWASP-XSS-P1** [E4]: OWASP Cross Site Scripting (XSS), Overview. https://community.owasp.org/attacks/xss/
  *Agent: Explains web attacks occur when malicious scripts are injected into web applications, matching the flow's classification*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9873 for web (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- files_total_bytes = 274 opposes web (contribution -1.199)

**Alternative explanations**

- The flow could be benign if it's a legitimate HTTP error response from a server, but the detector's high confidence and web-specific features make this unlikely.
- The flow might be bruteforce if it shows repeated probing, but the detector did not flag bruteforce (score 0.0002) and the features don't show repeated probing patterns.

**Limitations**

- We lack full packet-level details to confirm injection attempts (e.g., malicious script content).
- The detector's confidence is high (0.9873), but we rely on model output which may have seen similar patterns in training data.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for further web attack indicators (e.g., unusual request patterns, repeated error responses). If confirmed, apply web application firewall rules and network segmentation per MITRE ATT&CK mitig

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-ec7573cc | inspect_traffic | case_id=FLOW-00442, focus=overview | ok | 0.016 | 73863d0cb6e7f76a… |
| E2 | CALL-b080557a | run_detector | case_id=FLOW-00442 | ok | 0.031 | e414a7c5fa55672c… |
| E3 | CALL-cd981d62 | explain_prediction | case_id=FLOW-00442, target_class=None, top_k=3 | ok | 0.016 | 1fc982c0bdb3baf3… |
| E4 | CALL-82a5de17 | retrieve_knowledge | query=web application attack characteristics, top_k=3 | ok | 0.0 | 8438fe1dfde2dde0… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10788 tokens, 354.5 s.
- Trace: `traces/part4/baseline_run1/FLOW-00442_INV-094fedb6cacc.jsonl` (SHA-256 82f671517b5309a9…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
