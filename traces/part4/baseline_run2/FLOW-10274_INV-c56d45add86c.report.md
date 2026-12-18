# Incident report: FLOW-10274

**Decision: Attack (bruteforce).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-10274 |
| Decision | attack |
| Suspected class | bruteforce |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | bruteforce, score 0.9999 (classifier output, not the certainty of this assessment) |
| Investigation | INV-c56d45add86c, completed, assessment written by agent |
| Finished | 2026-12-17T15:07:59.771+00:00 |

## Decision justification

The flow exhibits characteristics (ftp service and ftp port group) that are 0.0% in benign flows, and the detector with 99.99% confidence classifies it as bruteforce. The explanation shows features that strongly support bruteforce.

Rests on: E1 (inspect_traffic), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts bruteforce with score 0.9999 (classifier output, not the certainty of this assessment).
2. [E1] service = ftp (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-10274. *Agent: ftp, which is 0.0% in benign flows, unusual*
3. [E1] dst_port_group = ftp (benign reference: same value in 0.0% of benign flows; unusual). Records: FLOW-10274. *Agent: ftp, which is 0.0% in benign flows, unusual*
4. [E3] Explanation of class bruteforce on the bruteforce logit (before softmax); positive supports bruteforce, negative opposes it: supporting dst_port_group = ftp (+5.632), service = ftp (+5.206); opposing hist_src_reset = 1 (-0.382). *Agent: Features that support bruteforce: ftp service and ftp port group; opposing feature: reset history*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **T1110.001-P2** [E4]: MITRE ATT&CK T1110.001 Brute Force: Password Guessing, Description. https://attack.mitre.org/techniques/T1110/001/
  *Agent: Shows FTP is a target for password guessing attacks, matching the flow's ftp service*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9999 for bruteforce (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- hist_src_reset = 1 opposes bruteforce (contribution -0.382)

**Alternative explanations**

- The flow could be legitimate FTP usage in a controlled test environment, but such usage is not observed in benign flows (0.0% rate).
- The reset history feature opposes bruteforce, but its small negative contribution (0.382) is outweighed by the strong positive contributions from ftp service and port group.

**Limitations**

- The detector is trained on limited attack data; may misclassify rare benign patterns.
- Only 8 tool calls allowed; we used 4, leaving 4 unused.

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for brute force attempts, verify if the flow is expected in the testbed, and if confirmed malicious, block the source and log the incident.

## For review

- limitations 2: the number 4 is not in any tool result.
- limitations 2: the number 4 is not in any tool result.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-54f9e0ae | inspect_traffic | case_id=FLOW-10274, focus=overview | ok | 0.016 | a255786c7d3ce971… |
| E2 | CALL-de9fb2d8 | run_detector | case_id=FLOW-10274 | ok | 0.015 | 87256816fb996aa9… |
| E3 | CALL-084f2ede | explain_prediction | case_id=FLOW-10274, target_class=None, top_k=3 | ok | 0.031 | 9f2e92928eafbe1c… |
| E4 | CALL-b086f253 | retrieve_knowledge | query=ftp brute force attack 5g oran testbed, top_k=3 | ok | 0.0 | 1ed3252e7e4ecdef… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: cfccbc21def6441a…; cases: agent.
- Totals: 4 tool calls, 5 LLM calls, 10584 tokens, 312.2 s.
- Trace: `traces/part4/baseline_run2/FLOW-10274_INV-c56d45add86c.jsonl` (SHA-256 087c416c345c8b80…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
