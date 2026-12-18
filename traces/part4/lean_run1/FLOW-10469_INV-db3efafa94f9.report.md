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
| Investigation | INV-db3efafa94f9, completed, assessment written by agent |
| Finished | 2026-12-17T10:34:00.484+00:00 |

## Decision justification

The flow uses ssh service and ssh port group, both 0.0% benign, and detector score 0.9999 for bruteforce, indicating a strong attack indicator.

Rests on: E1 (inspect_traffic), E3 (explain_prediction).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts bruteforce with score 0.9999 (classifier output, not the certainty of this assessment).
2. [E1] service = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-10469. *Agent: ssh service, which is 0.0% benign in flows*
3. [E1] dst_port_group = ssh (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-10469. *Agent: ssh port group, also 0.0% benign*
4. [E3] Explanation of class bruteforce on the bruteforce logit (before softmax); positive supports bruteforce, negative opposes it: supporting dst_port_group = ssh (+7.016), service = ssh (+3.034). *Agent: Detector features strongly support bruteforce class*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1110-P1** [E4]: MITRE ATT&CK T1110 Brute Force, Description. https://attack.mitre.org/techniques/T1110/
  *Agent: Describes brute force as systematic password guessing, matching the observed ssh service*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9999 for bruteforce (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- None found by the checks.

**Alternative explanations**

- The flow could be legitimate SSH login if from trusted source, but ssh service is 0.0% benign in normal flows, making this highly suspicious.

**Limitations**

- No evidence of legitimate SSH connection from known host or user.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Block the flow at ingress, log the attempt, and verify source IP legitimacy before allowing further connections.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-364a597e | inspect_traffic | case_id=FLOW-10469, focus=overview | ok | 0.016 | c90e04e5dc55ef25… |
| E2 | CALL-8202d161 | run_detector | case_id=FLOW-10469 | ok | 0.015 | 78932d9ba46e414b… |
| E3 | CALL-d711ddfe | explain_prediction | case_id=FLOW-10469, target_class=None, top_k=3 | ok | 0.032 | b0c3ffa5ef9a8018… |
| E4 | CALL-01f40666 | retrieve_knowledge | query=ssh service brute force detection, top_k=2 | ok | 0.062 | 577b259446b0f785… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 9885 tokens, 227.62 s.
- Trace: `traces/part4/lean_run1/FLOW-10469_INV-db3efafa94f9.jsonl` (SHA-256 63f7fe8fdedcdb0b…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
