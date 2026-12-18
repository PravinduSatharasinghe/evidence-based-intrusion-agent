# Part 2.2: Agent tools

Status: all four tools are working code, tested on the real cases and registered with the harness.
No LLM has used them yet; that is Part 2.3.

## 1. The four tools

| Tool | What it does | Returns |
|---|---|---|
| `inspect_traffic` | Reads the recorded flow and compares each value with benign training traffic | Record ID, observed values, benign range or share, number of unusual values |
| `run_detector` | Runs the Part 1 detector | Predicted class, four class scores, model ID |
| `explain_prediction` | Computes SHAP values for one class | Target class, method, output scale, feature values and contributions |
| `retrieve_knowledge` | Searches the local document collection | Passages with ID, title, URL and search score |

All are ordinary Python functions in `src/agent/tools.py` and `src/agent/knowledge.py`. They run on the CPU.
They read only `data/agent`, `data/knowledge` and the detector file.

Try them by hand:

```powershell
.venv\Scripts\python.exe src\try_tools.py FLOW-00003 "tcp connection attempt with no reply"
```

## 2. Design choices

**Inspect traffic.** A value is unusual if it lies outside the 1st–99th percentile of benign training traffic, or
belongs to a category seen in under 1% of it. The agent chooses a focus: overview, volume, timing, connection or
http. The overview always shows every unusual value. The unusual count covers all fields, whatever the focus.

**Explain prediction.** The detector is a linear model, so its SHAP values can be calculated exactly: coefficient ×
(value − training mean). No SHAP library or sampling is needed. Contributions are in logits, not probabilities. The
output also gives the starting value and the total of the features not listed, so the numbers can be added up.

**Retrieve knowledge.** BM25 keyword search, written in about 50 lines. It needs no second model, which saves memory
and energy, and the same query always gives the same result. A search with no match counts as a failed call.

## 3. Knowledge collection

85 passages from 15 sources, retrieved on 14 December 2026. Passages keep the original wording; only markup,
citation marks, page breaks and line wrapping are removed. URLs, licences and file hashes are in
`data/knowledge/sources.json`.

| Source | Used for | Licence |
|---|---|---|
| MITRE ATT&CK: T1498.001, T1499.001, T1499.002 | DoS | ATT&CK terms of use |
| MITRE ATT&CK: T1110, T1110.001 | Brute force | ATT&CK terms of use |
| MITRE ATT&CK: T1190, T1595.003 | Web attacks | ATT&CK terms of use |
| MITRE ATT&CK: T1046 | Port scanning, which the detector never learned | ATT&CK terms of use |
| OWASP: SQL injection, XSS, forced browsing | Web attacks | CC BY-SA 4.0 |
| RFC 4987, RFC 4732 | DoS, and benign causes such as a flash crowd | IETF Trust provisions |
| RFC 792 | ICMP errors with a benign cause | IETF Trust provisions |
| Zeek `conn.log` documentation | Meaning of connection states and history letters | CC BY 4.0 |

Less than one-fifth of each RFC is used as passages. The complete originals, with their notices, are kept
in `data/knowledge/sources`. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission
of The MITRE Corporation.

## 4. Review results

| Check | Result |
|---|---|
| Every tool on all 2,534 cases | No errors |
| Detector tool against the Part 1.2 predictions | Same class in every case |
| Explanation against the model's own output | Equal, within rounding |
| Explanation against removing a feature and re-running the model | Equal, within rounding |
| Conflict figures of Part 2.1, recomputed with the real tool on validation data | Same: 302 of 1,116 and 63 of 1,025 |
| Labels or IP addresses in the data the tools read | None |
| Automated tests (25 harness, 12 tools) | All pass |
| Eight faults added to the tools on purpose | Seven caught at first. The eighth (swapped class scores) led to a stricter test that catches it |
| Rebuilding the knowledge collection | Identical file |

**Search quality.** 30 questions were written with their expected sources before looking at the results. The second
set was written after the first had been used to review the collection.

| Set | Right source first | Right source in the first two |
|---|---|---|
| First, 18 questions | 16 | 17 |
| Second, 12 questions | 11 | 11 |

**Speed on this laptop** (median of all cases): inspect 1 ms, detector 8 ms, explanation 9 ms. Loading
everything takes about 3 s, once.

**Faults found and fixed during the review:** the Zeek entry for `S0` was missing, page footers had entered the ICMP
passages, and some RFC headings were attached to the wrong paragraph.

## 5. Limitations

- Keyword search needs matching words. "Port scan many ports rejected connections" does not find the port-scanning
  page, while "scanner probing open ports on remote host" does. The agent may have to rephrase its query.
- The collection is small and general. It contains no 5G O-RAN security source.
- SHAP values here assume independent features, but packet and byte counts are related. They describe the
  detector, not the cause of the traffic.
- A score is shown as 1.0 when it rounds to that. It is not certainty: the detector made 7 test errors above 0.9.
- "Unusual" is judged one field at a time, so a strange combination of normal values is not flagged.
- One case is one flow. No tool can show repeated attempts from the same source.
