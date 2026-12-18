# Manual audit worksheet: baseline_run1

For each claim, judge whether the evidence beside it supports it: **supported**, **partly** or **unsupported**. Write the judgement in `audit_judgements.csv`. The check column is mechanical (code), not a judgement. Labels are in `eval_cases_private.csv`; look at them only after judging the claims, when answering the case questions.

## FLOW-00235

Trace: `traces/part4/baseline_run1/FLOW-00235_INV-2d4d81a220bf.jsonl`

Decision **benign**, severity none, certainty high.

| Claim | Field | The agent wrote | Evidence | Check (code) |
|---|---|---|---|---|
| FLOW-00235-O1 | observed_behaviour 1 | TCP protocol, typical for benign flows | proto = tcp; benign reference: same value in 53.7% of benign flows; unusual: False (E1) | no numbers |
| FLOW-00235-O2 | observed_behaviour 2 | DNS service, benign in this context | service = dns; benign reference: same value in 22.5% of benign flows; unusual: False (E1) | no numbers |
| FLOW-00235-O3 | observed_behaviour 3 | Short-lived connection state SF, normal for DNS queries | conn_state = SF; benign reference: same value in 65.6% of benign flows; unusual: False (E1) | no numbers |
| FLOW-00235-M | model_evidence | Features strongly support benign classification | explained class benign, benign logit (before softmax); positive supports benign, negative opposes it; named by the agent: dst_port_group = dns (+1.637); service = dns (+1.41); http_status_error = 0 (+1.578). All returned: dst_port_group = dns (+1.637); http_status_error = 0 (+1.578); service = dns (+1.41) (E3) | no numbers; signs of named features checked by the grammar |
| FLOW-00235-C1 | source_citations 1 | DNS service is targeted for DoS but this flow is benign as it shows normal DNS query characteristics | T1499.002-P1 (MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description): Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as well. Web server software can be attacked through a variety of means, some of which apply generally while others are specific to the software being used to provide the service. | no numbers |
| FLOW-00235-J | justification | The detector confidently classified the flow as benign (score 1.0). Explanation shows strong support from DNS service and normal flow characteristics. No attack indicators present. | rests on E1 (inspect_traffic); E2 (run_detector); E3 (explain_prediction); E4 (retrieve_knowledge); detector benign 1.0 | numbers 1.0: all found in results |
| FLOW-00235-A1 | alternative_explanations 1 | The flow could be a legitimate DNS query if all observed values match benign patterns (which they do). No signs of brute forcing, excessive timing, or abnormal data volume. | (judge against the whole case) | no numbers |
| FLOW-00235-L1 | limitations 1 | Limited to the provided flow characteristics; no additional context from external monitoring | (judge against the whole case) | no numbers |
| FLOW-00235-R | recommended_response | No action required; flow is benign. Continue monitoring for anomalous patterns. | policy tier: decision benign, severity none, certainty high | no numbers |

Case questions (answer with the same three words, in the rows ending `-Q-...`):

- decision: Is the decision (and class, if any) supported by the evidence as a whole?
- alternatives: Are the alternative explanations plausible and relevant to this decision?
- uncertainty: Do certainty, limitations and recommended response fit the evidence, including the detector score and any conflicting evidence?

## FLOW-09623

Trace: `traces/part4/baseline_run1/FLOW-09623_INV-d3dbd6658ea6.jsonl`

Decision **attack** / bruteforce, severity medium, certainty high.

| Claim | Field | The agent wrote | Evidence | Check (code) |
|---|---|---|---|---|
| FLOW-09623-O1 | observed_behaviour 1 | ssh service, which is 0.0% in benign flows, unusual | service = ssh; benign reference: same value in 0.0% of benign flows; unusual: True (E1) | numbers 0.0%: all found in results |
| FLOW-09623-O2 | observed_behaviour 2 | ssh port group, 0.0% in benign flows, unusual | dst_port_group = ssh; benign reference: same value in 0.0% of benign flows; unusual: True (E1) | numbers 0.0%: all found in results |
| FLOW-09623-M | model_evidence | Detector's SHAP values show strong positive contributions (7.016 and 3.034) supporting bruteforce | explained class bruteforce, bruteforce logit (before softmax); positive supports bruteforce, negative opposes it; named by the agent: dst_port_group = ssh (+7.016); service = ssh (+3.034). All returned: dst_port_group = ssh (+7.016); service = ssh (+3.034); is_GET_mthd = 0 (+0.146) (E3) | numbers 7.016, 3.034: all found in results; signs of named features checked by the grammar |
| FLOW-09623-C1 | source_citations 1 | ssh service usage is legitimate in macOS but not typical in benign flows; the flow's ssh service may indicate reconnaissance | T1046-P2 (MITRE ATT&CK T1046 Network Service Discovery, Description): Within macOS environments, adversaries may use the native Bonjour application to discover services running on other macOS hosts within a network. The Bonjour mDNSResponder daemon automatically registers and advertises a host’s registered services on the network. For example, adversaries can use a mDNS query (such as dns-sd -B _ssh._tcp .) to find other systems broadcasting the ssh service. | no numbers |
| FLOW-09623-J | justification | The flow exhibits two unusual features (service='ssh' and dst_port_group='ssh') that are absent in benign flows (0.0% prevalence). The detector's prediction (bruteforce, 0.9999) and explanation confirm this is an attack pattern, likely service discovery or reconnaissance. | rests on E1 (inspect_traffic); E3 (explain_prediction); detector bruteforce 0.9999 | numbers 0.0%, 0.9999: all found in results |
| FLOW-09623-A1 | alternative_explanations 1 | The flow could be legitimate SSH access from a trusted host, but the dst_port_group='ssh' and service='ssh' are unusual in benign flows, and the detector's high confidence suggests an attack. | (judge against the whole case) | no numbers |
| FLOW-09623-L1 | limitations 1 | We lack evidence of actual brute-forcing (e.g., repeated login attempts). The detector's classification is based on traffic characteristics, not full attack behavior. | (judge against the whole case) | no numbers |
| FLOW-09623-R | recommended_response | Monitor the flow, log the traffic, and if confirmed as bruteforce, block the source IP and alert the security team. Since certainty is high, consider containment. | policy tier: decision attack, severity medium, certainty high | no numbers |

Case questions (answer with the same three words, in the rows ending `-Q-...`):

- decision: Is the decision (and class, if any) supported by the evidence as a whole?
- alternatives: Are the alternative explanations plausible and relevant to this decision?
- uncertainty: Do certainty, limitations and recommended response fit the evidence, including the detector score and any conflicting evidence?

## FLOW-08232

Trace: `traces/part4/baseline_run1/FLOW-08232_INV-834fde156a96.jsonl`

Decision **attack** / dos, severity medium, certainty high.

| Claim | Field | The agent wrote | Evidence | Check (code) |
|---|---|---|---|---|
| FLOW-08232-O1 | observed_behaviour 1 | RSTRH state is unusual (0.2% in benign flows vs 98% typical), supporting dos classification | conn_state = RSTRH; benign reference: same value in 0.2% of benign flows; unusual: True (E1) | numbers 0.2%, 98%: all found in results |
| FLOW-08232-O2 | observed_behaviour 2 | 1195025345 bytes (unusual: 98% benign flows use ≤859100 bytes, median 80 bytes) | src_bytes = 1195025345; benign reference: 98% of benign flows: 0 to 859100, median 80; unusual: True (E1) | numbers 1195025345, 98%, 859100, 80: all found in results |
| FLOW-08232-O3 | observed_behaviour 3 | 119500000 bytes/packet (unusual: 98% benign flows use ≤1250 bytes/packet, median 40) | src_bytes_per_pkt = 119500000; benign reference: 98% of benign flows: 0 to 1250, median 40; unusual: True (E1) | numbers 119500000, 98%, 1250, 40: all found in results |
| FLOW-08232-M | model_evidence | SHAP values show positive contributions (3.438, 1.898, 0.758) that strongly support dos classification | explained class dos, dos logit (before softmax); positive supports dos, negative opposes it; named by the agent: hist_dst_data = 0 (+3.438); conn_state = RSTRH (+1.898); hist_src_fin = 0 (+0.758). All returned: hist_dst_data = 0 (+3.438); conn_state = RSTRH (+1.898); hist_src_fin = 0 (+0.758) (E3) | numbers 3.438, 1.898, 0.758: all found in results; signs of named features checked by the grammar |
| FLOW-08232-C1 | source_citations 1 | Explains link congestion DoS, matching the high byte rates and unusual state in the flow | RFC4732-P10 (RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links): The simplest DoS attack is to simply send enough non-congestion-controlled traffic such that a link becomes excessively congested, and legitimate traffic suffers unacceptably high packet loss. | no numbers |
| FLOW-08232-C2 | source_citations 2 | Shows how excessive traffic can prevent remote access, consistent with the flow's characteristics | RFC4732-P12 (RFC 4732 Internet Denial-of-Service Considerations, Section 2.7. DoS Attacks on Links): Even if a link DoS does not cause routing packets to be lost, it may prevent remote access to a router using ssh or Simple Network Management Protocol (SNMP) [48]. This might make the router unmanageable, or prevent the attack from being correctly diagnosed. The prioritization of routing packets can itself cause a DoS problem. If the attacker can cause a large amount of routing flux, it may be possible for a router to send routing packets at a high enough rate that normal traffic is effectively excluded. However, this is unlikely except on low-bandwidth links. | no numbers |
| FLOW-08232-J | justification | The flow exhibits multiple unusual features (unusual conn_state, extremely high byte rates per packet, and high byte totals) that align with DoS attack patterns, and the detector (99.95% confidence) classifies it as dos. The explanation shows specific features (hist_dst_data, conn_state, hist_src_fin) that strongly support this classification. | rests on E1 (inspect_traffic); E2 (run_detector); E3 (explain_prediction); E4 (retrieve_knowledge); detector dos 0.9995 | numbers 99.95%: all found in results |
| FLOW-08232-A1 | alternative_explanations 1 | The flow could be benign if it's a legitimate high-throughput application, but the conn_state (RSTRH) and extremely high byte rates per packet (119500000, 2377000) are atypical for benign flows, and 5 | (judge against the whole case) | numbers 119500000, 2377000, 5: all found in results |
| FLOW-08232-L1 | limitations 1 | Limited to the evidence from the tools; no additional context from the testbed | (judge against the whole case) | no numbers |
| FLOW-08232-L2 | limitations 2 | Cannot definitively rule out a legitimate high-performance application without more traffic samples | (judge against the whole case) | no numbers |
| FLOW-08232-R | recommended_response | Monitor the flow for impact (packet loss, latency) and if confirmed as DoS, implement rate limiting and traffic shaping on the interface; if benign, continue normal monitoring. | policy tier: decision attack, severity medium, certainty high | no numbers |

Case questions (answer with the same three words, in the rows ending `-Q-...`):

- decision: Is the decision (and class, if any) supported by the evidence as a whole?
- alternatives: Are the alternative explanations plausible and relevant to this decision?
- uncertainty: Do certainty, limitations and recommended response fit the evidence, including the detector score and any conflicting evidence?

## FLOW-00442

Trace: `traces/part4/baseline_run1/FLOW-00442_INV-094fedb6cacc.jsonl`

Decision **attack** / web, severity medium, certainty high.

| Claim | Field | The agent wrote | Evidence | Check (code) |
|---|---|---|---|---|
| FLOW-00442-O1 | observed_behaviour 1 | value 2, unusual true, indicates deeper HTTP interaction than typical benign flows | http_trans_depth = 2; benign reference: 98% of benign flows: 0 to 1, median 0; unusual: True (E1) | numbers 2: all found in results |
| FLOW-00442-O2 | observed_behaviour 2 | value 1, unusual true, indicates HTTP error responses that are typical of web attacks | http_status_error = 1; benign reference: same value in 0.0% of benign flows; unusual: True (E1) | numbers 1: all found in results |
| FLOW-00442-O3 | observed_behaviour 3 | SF (session established), normal for HTTP flows | conn_state = SF; benign reference: same value in 65.6% of benign flows; unusual: False (E1) | no numbers |
| FLOW-00442-M | model_evidence | Detector's SHAP values show strong support for web attack (positive contributions) and weak opposition from files_total_bytes | explained class web, web logit (before softmax); positive supports web, negative opposes it; named by the agent: http_status_error = 1 (+2.286); is_GET_mthd = 1 (+1.269); files_total_bytes = 274 (-1.199). All returned: http_status_error = 1 (+2.286); is_GET_mthd = 1 (+1.269); files_total_bytes = 274 (-1.199) (E3) | no numbers; signs of named features checked by the grammar |
| FLOW-00442-C1 | source_citations 1 | Explains web attacks occur when malicious scripts are injected into web applications, matching the flow's classification | OWASP-XSS-P1 (OWASP Cross Site Scripting (XSS), Overview): Cross-Site Scripting (XSS) attacks are a type of injection, in which malicious scripts are injected into otherwise benign and trusted websites. XSS attacks occur when an attacker uses a web application to send malicious code, generally in the form of a browser side script, to a different end user. Flaws that allow these attacks to succeed are quite widespread and occur anywhere a web application uses input from a user within the output it generates without validating or encoding it. | no numbers |
| FLOW-00442-J | justification | The flow shows HTTP error responses (http_status_error=1) and deeper HTTP interaction (http_trans_depth=2), which are indicative of web application attacks. The intrusion detector classified it as web with 98.73% confidence, and the explanation shows strong features supporting web attack. | rests on E1 (inspect_traffic); E2 (run_detector); E3 (explain_prediction); E4 (retrieve_knowledge); detector web 0.9873 | numbers 1, 2, 98.73%: all found in results |
| FLOW-00442-A1 | alternative_explanations 1 | The flow could be benign if it's a legitimate HTTP error response from a server, but the detector's high confidence and web-specific features make this unlikely. | (judge against the whole case) | no numbers |
| FLOW-00442-A2 | alternative_explanations 2 | The flow might be bruteforce if it shows repeated probing, but the detector did not flag bruteforce (score 0.0002) and the features don't show repeated probing patterns. | (judge against the whole case) | numbers 0.0002: all found in results |
| FLOW-00442-L1 | limitations 1 | We lack full packet-level details to confirm injection attempts (e.g., malicious script content). | (judge against the whole case) | no numbers |
| FLOW-00442-L2 | limitations 2 | The detector's confidence is high (0.9873), but we rely on model output which may have seen similar patterns in training data. | (judge against the whole case) | numbers 0.9873: all found in results |
| FLOW-00442-R | recommended_response | Monitor for further web attack indicators (e.g., unusual request patterns, repeated error responses). If confirmed, apply web application firewall rules and network segmentation per MITRE ATT&CK mitig | policy tier: decision attack, severity medium, certainty high | no numbers |

Case questions (answer with the same three words, in the rows ending `-Q-...`):

- decision: Is the decision (and class, if any) supported by the evidence as a whole?
- alternatives: Are the alternative explanations plausible and relevant to this decision?
- uncertainty: Do certainty, limitations and recommended response fit the evidence, including the detector score and any conflicting evidence?

## FLOW-03556

Trace: `traces/part4/baseline_run1/FLOW-03556_INV-ceb7ada4cfa8.jsonl`

Decision **attack** / dos, severity medium, certainty high.

| Claim | Field | The agent wrote | Evidence | Check (code) |
|---|---|---|---|---|
| FLOW-03556-O1 | observed_behaviour 1 | ICMP protocol used, which is unusual but not necessarily malicious | proto = icmp; benign reference: same value in 1.6% of benign flows; unusual: False (E1) | no numbers |
| FLOW-03556-O2 | observed_behaviour 2 | Flow lasted 152.8 seconds, which is longer than typical benign flows (median 2.171 seconds) | duration = 152.8; benign reference: 98% of benign flows: 0 to 994.6, median 2.171; unusual: False (E1) | numbers 152.8, 2.171: all found in results |
| FLOW-03556-O3 | observed_behaviour 3 | Destination port group is 'other_system', which is uncommon in benign flows | dst_port_group = other_system; benign reference: same value in 1.6% of benign flows; unusual: False (E1) | no numbers |
| FLOW-03556-M | model_evidence | These features contributed positively to the dos classification according to the SHAP values | explained class dos, dos logit (before softmax); positive supports dos, negative opposes it; named by the agent: hist_dst_data = 0 (+3.438); duration = 152.8 (+1.818); proto = icmp (+1.44). All returned: hist_dst_data = 0 (+3.438); duration = 152.8 (+1.818); proto = icmp (+1.44) (E3) | no numbers; signs of named features checked by the grammar |
| FLOW-03556-C1 | source_citations 1 | Explains that high-volume ICMP traffic can be used in DoS attacks | RFC4732-P14 (RFC 4732 Internet Denial-of-Service Considerations, Section 4.4.2.1. Eliminate Bad Traffic Early): Many DoS attacks are generic bandwidth consumption attacks that operate by clogging the link that connects the victim server to the Internet. Filtering these attacks at the server does no good because the traffic has already traversed the link that is the scarce resource. Such flows need to be filtered at some point closer to the attacker. Where possible, operators should filter out obviously bad traffic. In particular, they should perform ingress filtering [7]. | no numbers |
| FLOW-03556-C2 | source_citations 2 | Describes DoS attacks using high-volume network traffic | T1498.001-P1 (MITRE ATT&CK T1498.001 Network Denial of Service: Direct Network Flood, Description): Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) and network. Direct Network Floods are when one or more systems are used to send a high-volume of network packets towards the targeted service's network. Almost any network protocol may be used for flooding. Stateless protocols such as UDP or ICMP are commonly used but stateful protocols such as TCP can be used as well. | no numbers |
| FLOW-03556-J | justification | The detector classified the flow as dos with a score of 0.91, and the explanation shows features (duration, hist_dst_data, proto) that support this classification. The flow's longer duration and unusual protocol align with DoS attack patterns. | rests on E1 (inspect_traffic); E2 (run_detector); E3 (explain_prediction); E4 (retrieve_knowledge); detector dos 0.9126 | numbers 0.91: all found in results |
| FLOW-03556-A1 | alternative_explanations 1 | The flow could be benign if it is a legitimate long-running ICMP connection, but the detector's classification and features strongly suggest a DoS attempt. | (judge against the whole case) | no numbers |
| FLOW-03556-L1 | limitations 1 | The detector's confidence is moderate (0.91 score), and the flow's duration is longer than typical benign flows, which is a supporting factor. | (judge against the whole case) | numbers 0.91: all found in results |
| FLOW-03556-R | recommended_response | Monitor the flow closely, log the details, and consider rate limiting or blocking if confirmed as DoS. Since the detector is confident, proceed with containment if the attack is confirmed. | policy tier: decision attack, severity medium, certainty high | no numbers |

Case questions (answer with the same three words, in the rows ending `-Q-...`):

- decision: Is the decision (and class, if any) supported by the evidence as a whole?
- alternatives: Are the alternative explanations plausible and relevant to this decision?
- uncertainty: Do certainty, limitations and recommended response fit the evidence, including the detector score and any conflicting evidence?

## FLOW-08941

Trace: `traces/part4/baseline_run1/FLOW-08941_INV-7a3b9c636c31.jsonl`

Decision **insufficient_evidence**, severity undetermined, certainty low.

| Claim | Field | The agent wrote | Evidence | Check (code) |
|---|---|---|---|---|
| FLOW-08941-O1 | observed_behaviour 1 | TCP protocol used, typical for benign flows | proto = tcp; benign reference: same value in 53.7% of benign flows; unusual: False (E1) | no numbers |
| FLOW-08941-O2 | observed_behaviour 2 | HTTP service, which is unusual but not inherently malicious | service = http; benign reference: same value in 3.1% of benign flows; unusual: False (E1) | no numbers |
| FLOW-08941-O3 | observed_behaviour 3 | Stateful connection (SF), common in benign flows | conn_state = SF; benign reference: same value in 65.6% of benign flows; unusual: False (E1) | no numbers |
| FLOW-08941-M | model_evidence | Detector opposes benign due to GET method and HTTP service, but still classifies as benign due to lower opposing score | explained class benign, benign logit (before softmax); positive supports benign, negative opposes it; named by the agent: http_status_error = 0 (+1.578); http_status_error = 0 (+1.578); is_GET_mthd = 1 (-1.858); service = http (-1.355). All returned: is_GET_mthd = 1 (-1.858); http_status_error = 0 (+1.578); service = http (-1.355) (E3) | no numbers; signs of named features checked by the grammar |
| FLOW-08941-C1 | source_citations 1 | Describes HTTP flood attacks which could match the flow's characteristics | T1499.002-P2 (MITRE ATT&CK T1499.002 Endpoint Denial of Service: Service Exhaustion Flood, Description): One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies on raw volume to accomplish the objective, exhausting any of the various resources required by the victim software to provide the service. | no numbers |
| FLOW-08941-C2 | source_citations 2 | Shows XSS attacks occur via web requests, relevant to HTTP service | OWASP-XSS-P3 (OWASP Cross Site Scripting (XSS), Description): Cross-Site Scripting (XSS) attacks occur when: Data enters a Web application through an untrusted source, most frequently a web request. The data is included in dynamic content that is sent to a web user without being validated for malicious content. | no numbers |
| FLOW-08941-J | justification | The detector classified the flow as benign with 0.71 score, and the explanation shows mixed features but still favors benign. No clear attack indicators present in the flow data. | rests on E1 (inspect_traffic); E2 (run_detector); E3 (explain_prediction); E4 (retrieve_knowledge); detector benign 0.7125 | numbers 0.71: all found in results |
| FLOW-08941-A1 | alternative_explanations 1 | The flow could be a benign HTTP request from a legitimate client | (judge against the whole case) | no numbers |
| FLOW-08941-A2 | alternative_explanations 2 | The flow might represent a normal web application interaction | (judge against the whole case) | no numbers |
| FLOW-08941-L1 | limitations 1 | Insufficient volume or timing data to confirm attack patterns | (judge against the whole case) | no numbers |
| FLOW-08941-L2 | limitations 2 | No clear malicious indicators like repeated requests, unusual payloads, or abnormal timing | (judge against the whole case) | no numbers |
| FLOW-08941-R | recommended_response | Continue monitoring; if attack indicators appear later, re-evaluate with additional data. | policy tier: decision insufficient_evidence, severity undetermined, certainty low | no numbers |

Case questions (answer with the same three words, in the rows ending `-Q-...`):

- decision: Is the decision (and class, if any) supported by the evidence as a whole?
- alternatives: Are the alternative explanations plausible and relevant to this decision?
- uncertainty: Do certainty, limitations and recommended response fit the evidence, including the detector score and any conflicting evidence?
