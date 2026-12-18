# Part 1.2: Detector evaluation

Model: `netslab-ids-logistic_regression-v2-c73218a9` (logistic regression, 3 KB). The test set was first
scored on 2026-12-13, after the model was final. `src/evaluate.py` refuses to score a different model.

## Hypothesis and result

Written in the script before the test set was opened, from cross-validation on training data:

| Expectation | Test result | Held? |
|---|---|---|
| Macro-F1 between 0.96 and 1.00 | 0.991 (95% interval 0.978–0.996) | Yes |
| Benign false-positive rate near 2% | 2.1% (0.7–4.2%) | Yes |
| Brute force is the least certain class | No errors, but only 4 independent families | Yes: the score is not strong evidence |

## Metrics

2,093 distinct behaviours. None of their families occurs in training or validation.

| Metric | Value |
|---|---|
| Accuracy | 0.988 |
| Macro precision | 0.989 |
| Macro recall | 0.993 |
| Macro F1 | 0.991 |
| Attacks called benign | 0.2% (2 of 1,054) |
| Always answering "benign" (baseline) | Accuracy 0.496, macro-F1 0.166 |

| Class | Precision | Recall | F1 | 95% interval for F1 | Behaviours | Families |
|---|---|---|---|---|---|---|
| Benign | 0.998 | 0.979 | 0.988 | 0.977–0.996 | 1,039 | 284 |
| Brute force | 1.000 | 1.000 | 1.000 | not meaningful | 36 | 4 |
| DoS | 0.968 | 0.998 | 0.983 | 0.957–0.995 | 511 | 41 |
| Web | 0.988 | 0.996 | 0.992 | 0.958–1.000 | 507 | 12 |

Intervals resample whole families, because related flows are not independent. With no brute-force errors
the method returns 1.000–1.000, which reflects four families and not certainty.

Accuracy is 0.999 when behaviours are weighted by the flows they represent. That figure is dominated by
a few repetitive floods, so the per-behaviour metrics above are the ones to quote.

![Confusion matrix](confusion_matrix.png)

## Errors

25 errors: 22 benign flows called attack, 2 SQL injections called benign, and 1 slowloris called Web.

| Pattern | Count | Top score | Reading |
|---|---|---|---|
| Benign ICMP messages called DoS | 7 | 0.71–0.91 | One-way traffic with no reply resembles a flood |
| Benign short or reset TCP connections called DoS | 10 | 0.62–0.99 | Unanswered or aborted connections resemble flood remnants |
| Benign fast HTTP requests called Web | 5 | 0.9997 | Very like attack requests; confidently wrong |
| SQL injection called benign | 2 of 5 | 0.71 | Looks like an ordinary web request without its payload |
| Slowloris called Web | 1 | 0.87 | A slow HTTP request |

Seven of the 25 errors have a top score above 0.9. **The classifier score is not the certainty of the
final assessment**, so the agent has to check it against other evidence.

## Files handed to the agent

| File | Contents |
|---|---|
| `data/agent/cases.parquet` | 2,534 cases: test and unseen-attack cases mixed |
| `data/agent/detector_predictions.parquet` | Predicted class, four class scores and model ID per case |

- The agent may read only `data/agent/`. No labels, flow IDs, row numbers or split names are there.
- `dst_ip` was removed at this stage. Attacks were defined partly by destination subnet, so the address
  would have revealed the label. The model never used it.
- The detector tool will still run the model live. Saved predictions are for checking that it agrees.
- `test_errors_private.csv` contains true labels. It is for choosing difficult cases only.

## Checks performed

- Metrics recomputed by hand from the exported predictions: identical.
- All 2,093 test labels traced back to the raw CSV: all match.
- No family or behaviour is shared between test and training or validation data.

## Limitations

- Some attack types are barely represented: 5 SQL injection, 6 XSS and 8 FTP behaviours.
- Eight unseen-attack (Probe) cases are identical to a behaviour of a known class, so no flow-level
  detector could separate them.
- Labels depend on the lab-subnet rule described in the Step 1 report.
- The test set is now used. Later model changes cannot be judged on it without bias.
