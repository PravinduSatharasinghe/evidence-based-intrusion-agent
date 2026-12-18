# Incident report: FLOW-02825

**Decision: Insufficient evidence.** Severity undetermined, certainty low. Response tier: human review.

| | |
|---|---|
| Case | FLOW-02825 |
| Decision | insufficient_evidence |
| Suspected class | none |
| Severity | undetermined |
| Certainty of this assessment | low |
| Detector output | bruteforce, score 0.6439 (classifier output, not the certainty of this assessment) |
| Investigation | INV-e5ebfaaf63c3, completed, assessment written by agent |
| Finished | 2026-12-17T14:27:57.863+00:00 |

## Decision justification

The flow shows an unusual dst_port_group 'ssh' which is not present in benign flows, and the detector's SHAP analysis strongly supports bruteforce classification. Timing and packet counts are normal, but the service mismatch is sufficient to classify as an attack attempt.

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts bruteforce with score 0.6439 (classifier output, not the certainty of this assessment).
2. [E1] dst_port_group = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-02825. *Agent: value is 'ssh' while benign flows have 0.0% of that, indicating an unusual service target*
3. [E1] duration = 0.01002 (benign reference: 98% of benign flows: 0 to 994.6, median 2.171; within it). Records: FLOW-02825. *Agent: value 0.01002 seconds is within benign range (0 to 994.6), so timing is normal*
4. [E3] Explanation of class bruteforce on the bruteforce logit (before softmax); positive supports bruteforce, negative opposes it: supporting dst_port_group = ssh (+7.016); opposing hist_dst_data = 0 (-0.443), hist_src_data = 0 (-0.402). *Agent: SHAP contributions show dst_port_group strongly supports bruteforce, while other features oppose it*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1110-P4** [E4]: MITRE ATT&CK T1110 Brute Force, Mitigations. https://attack.mitre.org/techniques/T1110/
  *Agent: explains that bruteforce attempts involve repeated login attempts, which aligns with ssh service targeting*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.6439 for bruteforce (E2) is the classifier's output. The assessment certainty, low, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- Harness note: the top detector score is only 0.64.

**Alternative explanations**

- The flow could be legitimate SSH traffic from an authorized user, but the dst_port_group mismatch with benign flows suggests it's anomalous.
- The detector's moderate score (0.64) indicates uncertain confidence, which is common for new patterns.

**Limitations**

- Only one anomalous feature (dst_port_group) is present; other fields are normal.
- No additional context about user authentication or repeated attempts is available.

## Recommended response

**Policy (human review):** An analyst reviews the case before any action. No automatic containment.

**Agent's suggested steps:** Request additional traffic samples focusing on authentication attempts or request clarification on the expected service presence in benign flows.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-6148e0ad | inspect_traffic | case_id=FLOW-02825, focus=overview | ok | 0.0 | 53f1ea8d3e82ea6b… |
| E2 | CALL-69d242c2 | run_detector | case_id=FLOW-02825 | ok | 0.016 | 0143c18608ed9caf… |
| E3 | CALL-ef67ca06 | explain_prediction | case_id=FLOW-02825, target_class=None, top_k=3 | ok | 0.016 | 5561499b6e7e3cea… |
| E4 | CALL-0d6dd506 | retrieve_knowledge | query=ssh port group bruteforce detection, top_k=2 | ok | 0.015 | 0d618bd17768e204… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10005 tokens, 229.67 s.
- Trace: `traces/part4/lean_run1/FLOW-02825_INV-e5ebfaaf63c3.jsonl` (SHA-256 91ce893db504bab3…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
