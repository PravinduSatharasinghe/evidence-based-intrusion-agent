"""Part 4.1: choose the fixed set of held-out cases for the agent evaluation, before any agent run on them.

The rule, written before selection (seed 2026):
  - benign, 7: 4 that the detector gets right, and 3 detector false alarms, one of each kind seen in the test
    errors (ICMP "OTH" scored dos, HTTP scored web with 0.9997, reset connections "ShR" scored dos);
  - brute force, 3: 2 SSH and 1 FTP;
  - DoS, 5: one each of tcp_ack, syn, udp and slowloris that the detector gets right, and the only DoS
    detector error (a slowloris flow scored web);
  - web, 5: one each of dir_bruteforce, http_flood, xss and sql_injection that the detector gets right, and one of
    the two sql_injection flows the detector missed (scored benign);
  - probe, 4: the class the detector never learned, one flow for each class the detector gives it (benign,
    bruteforce, dos, web). Reported separately: the agent cannot name it, only call it an attack of class "other".
Inside each group, flows are drawn at random. That gives 20 cases from the trained classes (5 detector errors)
and 4 unseen-class cases.

Writes reports/part4/eval_cases.json (case IDs only, in a shuffled order) and
reports/part4/eval_cases_private.csv (labels, for scoring only; the agent never reads the reports folder).

Usage: python src/select_eval_cases.py
"""
import json

import numpy as np
import pandas as pd

from config import AGENT_DATA, PROCESSED, ROOT

SEED = 2026
OUT = ROOT / "reports" / "part4"


def main():
    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")[["case_id", "category", "attack_type", "split"]]
    cases = pd.read_parquet(AGENT_DATA / "cases.parquet")[["case_id", "proto", "service", "conn_state", "history"]]
    pred = pd.read_parquet(AGENT_DATA / "detector_predictions.parquet")
    pred["top_score"] = pred.filter(like="score_").max(axis=1).round(4)
    pool = cases.merge(pred[["case_id", "predicted_class", "top_score"]], on="case_id").merge(labels, on="case_id")
    # Trained classes: test split only. Probe flows all went to the unseen file, never to training, whatever split
    # their family was given.
    assert (pool.loc[pool["category"] != "probe", "split"] == "test").all(), "only held-out flows may be chosen"
    right = pool["predicted_class"] == pool["category"]
    rng = np.random.default_rng(SEED)

    def draw(mask, n, group, why):
        rows = pool[mask & ~pool["case_id"].isin(chosen["case_id"] if len(chosen) else [])]
        if len(rows) < n:
            raise SystemExit(f"{group}: only {len(rows)} flows for '{why}'")
        picked = rows.iloc[rng.choice(len(rows), n, replace=False)].assign(group=group, why=why, pool_size=len(rows))
        return pd.concat([chosen, picked]) if len(chosen) else picked

    chosen = pd.DataFrame()
    b, t = pool["category"] == "benign", pool["attack_type"]
    chosen = draw(b & right, 4, "benign", "detector right")
    chosen = draw(b & (pool["proto"] == "icmp") & (pool["predicted_class"] == "dos"), 1, "benign",
                  "detector false alarm: ICMP OTH scored dos")
    chosen = draw(b & (pool["service"] == "http") & (pool["predicted_class"] == "web"), 1, "benign",
                  "detector false alarm: HTTP scored web")
    chosen = draw(b & (pool["history"] == "ShR") & (pool["predicted_class"] == "dos"), 1, "benign",
                  "detector false alarm: reset connection scored dos")
    chosen = draw((t == "ssh") & right, 2, "bruteforce", "detector right: ssh")
    chosen = draw((t == "ftp") & right, 1, "bruteforce", "detector right: ftp")
    for kind in ("tcp_ack", "syn", "udp", "slowloris"):
        chosen = draw((t == kind) & right, 1, "dos", f"detector right: {kind}")
    chosen = draw((pool["category"] == "dos") & ~right, 1, "dos", "detector error: scored as another class")
    for kind in ("dir_bruteforce", "http_flood", "xss", "sql_injection"):
        chosen = draw((t == kind) & right, 1, "web", f"detector right: {kind}")
    chosen = draw((t == "sql_injection") & ~right, 1, "web", "detector error: sql_injection scored benign")
    for scored in ("benign", "bruteforce", "dos", "web"):
        chosen = draw((pool["category"] == "probe") & (pool["predicted_class"] == scored), 1, "probe (unseen)",
                      f"unseen class, detector says {scored}")

    chosen = chosen.iloc[rng.permutation(len(chosen))].reset_index(drop=True)  # run order hides the groups
    OUT.mkdir(parents=True, exist_ok=True)
    columns = ["case_id", "group", "why", "category", "attack_type", "predicted_class", "top_score", "pool_size"]
    chosen[columns].to_csv(OUT / "eval_cases_private.csv", index=False)
    (OUT / "eval_cases.json").write_text(json.dumps({
        "selection_seed": SEED, "rule": "src/select_eval_cases.py (docstring)",
        "case_file": "data/agent/cases.parquet", "cases": chosen["case_id"].tolist()}, indent=2), encoding="utf-8")
    print(chosen[columns].to_string(index=False))
    print(f"\n{len(chosen)} cases; detector errors among trained classes: "
          f"{int(((chosen['predicted_class'] != chosen['category']) & (chosen['category'] != 'probe')).sum())}")


if __name__ == "__main__":
    main()
