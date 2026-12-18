# Incident report: FLOW-10469

**Decision: Attack (bruteforce).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-10469 |
| Decision | attack |
| Suspected class | bruteforce |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | bruteforce, score 0.9999 (classifier output, not the certainty of this assessment) |
| Investigation | INV-f6cdd5e272f6, completed, assessment written by agent |
| Finished | 2026-12-17T08:30:09.444+00:00 |

## Decision justification

The flow shows ssh service and ssh port group, both 0.0% in benign flows, indicating potential brute force. Detector confidence 99.99% and explanation confirm bruteforce classification.

Rests on: E1 (inspect_traffic), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts bruteforce with score 0.9999 (classifier output, not the certainty of this assessment).
2. [E1] service = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-10469. *Agent: ssh service, which is 0.0% in benign flows, unusual*
3. [E1] dst_port_group = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-10469. *Agent: ssh port group, 0.0% in benign flows, unusual*
4. [E3] Explanation of class bruteforce on the bruteforce logit (before softmax); positive supports bruteforce, negative opposes it: supporting dst_port_group = ssh (+7.016), service = ssh (+3.034). *Agent: Detector's SHAP values show strong positive contributions (7.016 and 3.034) supporting bruteforce*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1110-P1** [E4]: MITRE ATT&CK T1110 Brute Force, Description. https://attack.mitre.org/techniques/T1110/
  *Agent: Explains that SSH brute forcing is a known attack technique matching the observed service*
- **T1110.001-P2** [E4]: MITRE ATT&CK T1110.001 Brute Force: Password Guessing, Description. https://attack.mitre.org/techniques/T1110/001/
  *Agent: Lists SSH as a commonly targeted service for brute force attacks*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9999 for bruteforce (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- None found by the checks.

**Alternative explanations**

- The flow could be legitimate SSH access from an authorized user, but the detector's high confidence and the fact that ssh is 0.0% in benign flows make this unlikely.

**Limitations**

- We cannot definitively rule out legitimate SSH use without additional context (e.g., source IP, user, authentication method). The detector's strong prediction and matching features support the attack.
- The flow duration (25.07s) is within normal range, but ssh brute force typically involves many short connections; the single connection may still indicate probing.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for repeated SSH connections from the same source, block the source IP if unauthorized, and verify if the connection is from a trusted host. If confirmed as brute force, implement rate-limit,账

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-4877dac5 | inspect_traffic | case_id=FLOW-10469, focus=overview | ok | 0.031 | c90e04e5dc55ef25… |
| E2 | CALL-629f2d2a | run_detector | case_id=FLOW-10469 | ok | 0.031 | 78932d9ba46e414b… |
| E3 | CALL-db6fce2e | explain_prediction | case_id=FLOW-10469, target_class=None, top_k=3 | ok | 0.0 | b0c3ffa5ef9a8018… |
| E4 | CALL-a5909b56 | retrieve_knowledge | query=ssh brute force detection, top_k=3 | ok | 0.0 | 0371a3b3f06758a7… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10587 tokens, 335.23 s.
- Trace: `traces/part4/baseline_run1/FLOW-10469_INV-f6cdd5e272f6.jsonl` (SHA-256 e911a7e202a23ef6…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
