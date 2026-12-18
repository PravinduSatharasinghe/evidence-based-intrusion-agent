# Incident report: FLOW-09206

**Decision: Attack (dos).** Severity medium, certainty high. Response tier: contain.

| | |
|---|---|
| Case | FLOW-09206 |
| Decision | attack |
| Suspected class | dos |
| Severity | medium |
| Certainty of this assessment | high |
| Detector output | dos, score 0.9993 (classifier output, not the certainty of this assessment) |
| Investigation | INV-a7f1cf3ae602, completed, assessment written by agent |
| Finished | 2026-12-16T18:56:23.131+00:00 |

## Decision justification

The flow shows unusual connection state (RSTRH), large per-packet data transfer, and total bytes far exceeding benign thresholds, which aligns with denial-of-service characteristics. Detector confidence is high (0.9993).

Rests on: E1 (inspect_traffic), E2 (run_detector), E3 (explain_prediction), E4 (retrieve_knowledge).

## Key findings

Statements are written by code from the tool results. Notes in italics are the agent's reading.

1. [E2] The detector (netslab-ids-logistic_regression-v2-c73218a9) predicts dos with score 0.9993 (classifier output, not the certainty of this assessment).
2. [E1] conn_state = RSTRH (benign reference: same value in 0.2% of benign flows; unusual). Records: FLOW-09206. *Agent: RSTRH is unusual (0.2% in benign flows), suggesting abnormal connection handling*
3. [E1] src_bytes_per_pkt = 75610000 (benign reference: 98% of benign flows: 0 to 1250, median 40; unusual). Records: FLOW-09206. *Agent: 75610000 bytes per packet is far above benign median (40 bytes), indicating large data transfer*
4. [E1] dst_bytes = 347166153 (benign reference: 98% of benign flows: 0 to 3458000, median 128; unusual). Records: FLOW-09206. *Agent: 347166153 bytes total exceeds benign median (3458000 bytes)*
5. [E3] Explanation of class dos on the dos logit (before softmax); positive supports dos, negative opposes it: supporting hist_dst_data = 0 (+3.438). *Agent: SHAP contributions show features that strongly support 'dos' classification*

> Contributions describe how the detector reached its score. They do not show what caused the traffic.

## Security interpretation and source citations

- **RFC4732-P10** [E4]: RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links. https://www.rfc-editor.org/rfc/rfc4732.txt
  *Agent: Explains link congestion DoS which matches high packet data and unusual connection state*

> A passage describes a mechanism in general; it does not by itself show that this flow is an attack.

## Uncertainty

The detector score of 0.9993 for dos (E2) is the classifier's output. The assessment certainty, high, is the agent's judgement after weighing all the evidence.

**Conflicting evidence**

- None found by the checks.

**Alternative explanations**

- benign: normal high-volume web traffic with similar connection state

**Limitations**

- Flow timing and protocol details not fully visible in current snapshot

## Recommended response

**Policy (contain):** Contain the source in proportion to the attack (for example rate-limit or block it) once its scope is confirmed.

**Agent's suggested steps:** Monitor for sustained high traffic, verify if link congestion is causing service degradation, and consider rate limiting if attack persists.

## Evidence and provenance

| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |
|---|---|---|---|---|---|---|
| E1 | CALL-3d066eb4 | inspect_traffic | case_id=FLOW-09206, focus=overview | ok | 0.047 | 3c5f1b5369bf2c39… |
| E2 | CALL-c629347d | run_detector | case_id=FLOW-09206 | ok | 0.219 | 7b71b92698ba6e69… |
| E3 | CALL-a39cc400 | explain_prediction | case_id=FLOW-09206, target_class=None, top_k=3 | ok | 0.015 | 8567050f241a2220… |
| E4 | CALL-55232c32 | retrieve_knowledge | query=5G O-RAN dos attack patterns, top_k=3 | ok | 0.0 | cc47fbb199bdbf92… |

- Model: Granite 4.2 3B, Q4_K_M (4-bit), Apache 2.0; runtime: llama.cpp b13267, CPU only.
- Code SHA-256: bbd8a5dcac216c9c…; cases: validation.
- Totals: 4 tool calls, 5 LLM calls, 10646 tokens, 304.11 s.
- Trace: `traces/FLOW-09206_INV-a7f1cf3ae602.jsonl` (SHA-256 d38e3e255016c332…).
- Validation: passed, 13 of 13 checks, with replay of every tool call.
