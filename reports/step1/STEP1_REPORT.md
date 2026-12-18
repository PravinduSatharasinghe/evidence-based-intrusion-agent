# Step 1: Dataset and model setup (Part 1.1)

Status: complete. The detector learns Benign, DoS, Brute force and Web; Probe is kept as an attack it
never learns (section 7). Test results are in `reports/part1_2/PART1_2_REPORT.md`.

## 1. Data used

| Item | Value |
|---|---|
| Dataset | NetsLab-5GORAN-IDD, Kaggle version 4 (updated 2025-08-13), CC BY 4.0 |
| File | `Network_Dataset.csv`, 227,184,406 bytes (SHA-256 in `data/raw/dataset_record.json`) |
| Contents | 1,723,817 rows, 26 columns of Zeek flow features, no null cells |
| Not used | Raw packet captures and radio telemetry (rest of the 146 GB) |

`attack_category`, `attack_type` and `traffic_type` are labels. They are stored only in
`labels_private.parquet`, never in the feature files.

## 2. What the audit found

| # | Hypothesis | Observation | Action |
|---|---|---|---|
| H1 | Repeated flow IDs come from a faulty HTTP x files join | 1,723,817 rows hold 1,604,266 unique flows. Three benign flows fill 32,400 rows each, 57% of all benign rows. Connection fields never vary within a flow ID | One row per flow ID |
| H2 | Connections were captured at several NAT points | 100% of HTTP-flood, 89% of DDoS-UDP and 30% of benign connections appear under three source IPs with matching ports and near-equal durations. Packet counts double at two points | Keep one point, `172.31.0.134`, which sees benign and attack traffic |
| H3 | Attack captures include background traffic labelled as attack | Only 12% of "ssh" brute-force flows go to the lab subnet; the rest is mainly web, DNS and STUN traffic | Attack = flows aimed at `192.168.0.0/24`. The other 41,206 flows are set aside as *ambient*, with unverified labels |
| H4 | DoS and DDoS cannot be separated per flow | 48% of DoS and 47% of DDoS flows share an identical behaviour with the other class | DDoS excluded |
| H5 | A random split leaks | 95% of randomly held-out flows have a near-identical twin in training; macro-F1 is then 0.997 | Split by behaviour family |

H3 relies on the destination address, so it is an inference about the labels, not a correction
confirmed by the dataset's authors.

ICMP floods are also excluded: Zeek merges each flood into one flow, leaving two usable flows.

## 3. Study population

| Class | Flows | Distinct behaviours | Families | Train | Val | Test |
|---|---|---|---|---|---|---|
| Benign | 11,081 | 5,196 | 1,428 | 3,118 | 1,039 | 1,039 |
| DoS | 206,140 | 2,439 | 196 | 1,351 | 577 | 511 |
| Probe (unseen test only) | 63,150 | 441 | 204 | – | – | 441 |
| Brute force | 3,013 | 250 | 24 | 184 | 30 | 36 |
| Web | 94,424 | 5,675 (2,665 kept) | 70 | 1,663 | 495 | 507 |

- A **behaviour** is a distinct set of model inputs. One flow per behaviour is kept, with a weight
  recording how many flows it represents.
- A **family** groups behaviours with the same protocol, service, state, TCP flags and port group, and
  similar sizes. No family appears in two partitions.
- At most 200 behaviours are kept per family, because one directory brute-force family held 44% of Web.
- The split was drawn with Probe included and did not change when Probe was moved out.
- The CSV has no timestamp or capture ID, so a true session or time split is not possible.

## 4. Features and preprocessing

- 54 model inputs: 13 numeric (log-scaled), 11 binary (8 from TCP history) and one-hot protocol,
  service, connection state and destination-port group.
- Excluded: IP addresses, flow IDs, row order, raw ports and all labels.
- "No service identified" is kept as its own category. Imbalance is handled with balanced class weights.
- Category vocabularies and the benign reference (7,063 flows) come from training families only.
- Case IDs are random, because the CSV's row order reveals the class.

## 5. Detector

The selection rule was fixed before any score was seen: best family-grouped 5-fold CV on training
data, then the smallest model within one standard error.

| Model | CV macro-F1 (± SE) | Validation macro-F1 | Size |
|---|---|---|---|
| Majority class | 0.165 ± 0.001 | 0.163 | 1 KB |
| **Logistic regression (selected)** | **0.988 ± 0.001** | **0.994** | **3 KB** |
| Decision tree | 0.968 ± 0.017 | 0.969 | 6 KB |
| Random forest | 0.987 ± 0.004 | 0.996 | 613 KB |
| Extra trees | 0.986 ± 0.004 | 0.998 | 1,214 KB |
| LightGBM | 0.990 ± 0.002 | 0.999 | 492 KB |

Model ID: `netslab-ids-logistic_regression-v2-c73218a9`. Validation F1: benign 0.992, brute force 1.000
(only 30 behaviours), DoS 0.991, Web 0.995. Benign false-positive rate: 1.4%. Of the 16 validation
errors, 15 are benign flows called attack; 7 of those are ICMP messages called DoS.

### Was the rule's choice sound?

The rule looked only at macro-F1 and size, so both finalists were compared more widely. This check was
run after selection and did not change it.

| Check | Logistic regression | LightGBM |
|---|---|---|
| 50 grouped folds, macro-F1 (± SD) | **0.986 ± 0.007** | 0.977 ± 0.042 |
| Worst fold | **0.962** | 0.823 |
| Folds won | 10 | **40** |
| Benign false positives in CV | 1.9% | **0.7%** |
| Validation errors | 16 | **3** |
| Ambient flows called attack | 15% | **7%** |
| Attack types left out of training, mean any-attack recall | **74%** | 41% |

LightGBM is usually slightly better, but fails badly on some folds and on unfamiliar attacks. Logistic
regression is steadier and generalises better, at the price of more false alarms. Its SHAP values can
also be computed exactly under the feature-independence assumption. The choice was kept.

## 6. Attempts to break the result

| Check | Result | Reading |
|---|---|---|
| Families shared between partitions | 0 | Pass |
| Labels or identifiers in feature files | None | Pass |
| Shuffled training labels, 20 runs | Macro-F1 0.17 on average (0.07–0.39) | Pass on average; single runs vary widely |
| Benign rows from the later part of the file, taken as later captures (inferred from row order) | 0.9% false positives | Pass |
| Full training rerun | Identical model file | Pass |
| Ambient flows recorded during attacks | 15% called attack; reset TCP flows with no identified service (`RSTO`) 96% | **Weakness**: well above the 1.4% on validation |
| Attack types left out of training | Any-attack recall: SYN, ACK, UDP, slowloris and most web types 94–100%; SQL injection 57%; **SSH 0%, FTP 0%** | **Weakness**: brute force on a new service is missed |
| Remove port group and service | CV macro-F1 falls to 0.818 | **Weakness**: brute force is recognised largely by service |

## 7. Why Probe is not a trained class

Decision of 2026-12-13: train on three attack classes and keep Probe as an unseen-attack test. Same
partitions, 15 grouped folds:

| | With Probe | Without Probe |
|---|---|---|
| Logistic regression, CV macro-F1 | 0.922 | 0.985 |
| LightGBM, CV macro-F1 | 0.945 | 0.990 |
| Flows identical across classes | 51,142 | 32 |

- **Compliance:** benign plus three attack classes is the brief's minimum.
- **Reason:** a SYN flood against a closed port and a port scan both look like one SYN and one reset.
  Telling them apart needs timing across flows, which the CSV lacks. The task becomes easier; the
  detector does not become better.
- **Cost:** the final detector calls 68% of the 441 Probe behaviours benign, and 64% get a top score
  above 0.9. A high score therefore does not mean the traffic belongs to a known class.
- **Use:** Probe cases are stored in the neutrally named `features_unseen.parquet` to test the agent's
  insufficient-evidence decision. They will be reported separately from the standard evaluation.

## 8. Limitations to carry forward

- Benign traffic at this capture point contains no SSH or FTP, so a legitimate login could look like
  brute force. The agent must offer this as an alternative explanation.
- Benign flows go mostly to the internet and attacks to one lab server. IPs are excluded, but indirect
  cues may remain.
- A single flow carries no rate or repetition context.
- Brute force has only 24 families, so its scores are uncertain.
- Validation data has now informed several comparisons. Only the sealed test set gives a clean estimate.
- Results describe this testbed, not 5G O-RAN networks in general.
