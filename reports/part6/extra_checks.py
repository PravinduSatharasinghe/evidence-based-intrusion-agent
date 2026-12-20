"""Three counts used in the final report, computed from the recorded Part 4 traces (no LLM is run).

1. Tool order: which sequences of tools the agent used over the four evaluation batches.
2. Rule alone: what the harness's open-issue rule would give without the LLM: "undecided" if the trace holds a weak
   or conflicting evidence note, otherwise the detector's class. This is a post-hoc analysis.
3. Impossible sizes: test flows whose average source bytes per packet exceed 65,535, the largest IPv4 packet.
   This part needs data/processed (made by src/prepare.py).

Usage: .venv\\Scripts\\python.exe reports\\part6\\extra_checks.py
"""
import json
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
BATCHES = ["baseline_run1", "baseline_run2", "lean_run1", "lean_run2"]
truth = pd.read_csv(ROOT / "reports/part4/eval_cases_private.csv").set_index("case_id")["category"]


def events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


out = {"tool_sequences": Counter(), "rule_alone": {}}
for batch in BATCHES:
    rule = Counter()
    for run in events(ROOT / f"reports/part4/runs/{batch}.jsonl"):
        if run["event"] != "investigation":
            continue
        trace = events(ROOT / run["trace"])
        calls = [e for e in trace if e["event"] == "tool_call"]
        out["tool_sequences"][" > ".join(e["tool"] for e in calls)] += 1
        detector = next(e["result"]["predicted_class"] for e in calls if e["tool"] == "run_detector" and e["status"] == "ok")
        label = truth[run["case_id"]]
        if label == "probe":
            continue
        issue = any(e["event"] == "evidence_note" for e in trace)
        rule["undecided" if issue else "right" if detector == label else "wrong"] += 1
        if label == "benign" and not issue and detector != "benign":
            rule["false_positives"] += 1
    out["rule_alone"][batch] = dict(rule)

labels_file = ROOT / "data/processed/labels_private.parquet"
if labels_file.exists():
    cases = pd.read_parquet(ROOT / "data/agent/cases.parquet").merge(
        pd.read_parquet(labels_file)[["case_id", "category"]], on="case_id")
    too_big = cases["src_bytes"] / cases["src_pkts"].clip(lower=1) > 65535
    out["impossible_bytes_per_packet"] = {
        c: {"flows": int(too_big[g].sum()), "of": len(g)} for c, g in cases.groupby("category").groups.items()}

(Path(__file__).parent / "extra_checks.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
