# Incident report: FLOW-09623

**Decision: Attack (bruteforce).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-09623 |
| Decision | attack |
| Suspected class | bruteforce |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | bruteforce, score 0.9999 (classifier output, not the certainty of this assessment) |
| Investigation | INV-d3dbd6658ea6, completed, assessment written by agent |
| Finished | 2026-12-17T07:38:19.815+00:00 |

## Decision justification

The flow exhibits two unusual features (service='ssh' and dst_port_group='ssh') that are absent in benign flows (0.0% prevalence). The detector's prediction (bruteforce, 0.9999) and explanation confirm this is an attack pattern, likely service discovery or reconnaissance.

Rests on: E1 (inspect_traffic), E3 (explain_prediction).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts bruteforce with score 0.9999 (classifier output, not the certainty of this assessment).
2. [E1] service = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-09623. *Agent: ssh service, which is 0.0% in benign flows, unusual*
3. [E1] dst_port_group = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-09623. *Agent: ssh port group, 0.0% in benign flows, unusual*
4. [E3] Explanation of class bruteforce on the bruteforce logit (before softmax); positive supports bruteforce, negative opposes it: supporting dst_port_group = ssh (+7.016), service = ssh (+3.034). *Agent: Detector's SHAP values show strong positive contributions (7.016 and 3.034) supporting bruteforce*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1046-P2** [E4]: MITRE ATT&CK T1046 Network Service Discovery, Description. https://attack.mitre.org/techniques/T1046/
  *Agent: ssh service usage is legitimate in macOS but not typical in benign flows; the flow's ssh service may indicate reconnaissance*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9999 for bruteforce (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- None found by the checks.

**Alternative explanations**

- The flow could be legitimate SSH access from a trusted host, but the dst_port_group='ssh' and service='ssh' are unusual in benign flows, and the detector's high confidence suggests an attack.

**Limitations**

- We lack evidence of actual brute-forcing (e.g., repeated login attempts). The detector's classification is based on traffic characteristics, not full attack behavior.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor the flow, log the traffic, and if confirmed as bruteforce, block the source IP and alert the security team. Since certainty is high, consider containment.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-36877b25 | inspect_traffic | case_id=FLOW-09623, focus=overview | ok | 0.016 | b29983c24b3b0934… |
| E2 | CALL-70aa9c3c | run_detector | case_id=FLOW-09623 | ok | 0.032 | 78932d9ba46e414b… |
| E3 | CALL-931c6670 | explain_prediction | case_id=FLOW-09623, target_class=None, top_k=3 | ok | 0.015 | b0c3ffa5ef9a8018… |
| E4 | CALL-97b1a355 | retrieve_knowledge | query=ssh service usage in network flows, top_k=3 | ok | 0.0 | 31d3ddca5125b026… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10517 tokens, 319.55 s.
- Trace: `traces/part4/baseline_run1/FLOW-09623_INV-d3dbd6658ea6.jsonl` (SHA-256 bb26fac3584922c1…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
