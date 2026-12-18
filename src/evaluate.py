"""Part 1.2: score the sealed test set, then export label-free files for the agent.

Expectations written before the test set was opened, from grouped CV on training data:
  macro-F1 between 0.96 and 1.00, benign false-positive rate near 2%, and brute
  force the least certain class (few families).

The script refuses to score a different model once a result exists, so the test
set cannot be used to choose between models.

Usage: python src/evaluate.py
"""
import json
import shutil
from datetime import datetime, timezone

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

from config import AGENT_DATA, HIDDEN_FROM_AGENT, MODEL_CLASSES as CLASSES, MODELS, PROCESSED, REPORT_12, SEED
from train import load

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

RESULT = REPORT_12 / "test_evaluation.json"
NAMES = {"benign": "Benign", "bruteforce": "Brute force", "dos": "DoS", "web": "Web"}


def metrics(truth, pred):
    precision, recall, f1, support = precision_recall_fscore_support(
        truth, pred, labels=CLASSES, average=None, zero_division=0)
    return {
        "accuracy": accuracy_score(truth, pred), "macro_precision": precision.mean(),
        "macro_recall": recall.mean(), "macro_f1": f1.mean(),
        "benign_false_positive_rate": float((pred[truth == "benign"] != "benign").mean()),
        "missed_attack_rate": float((pred[truth != "benign"] == "benign").mean()),
        "per_class": {c: {"precision": precision[i], "recall": recall[i], "f1": f1[i], "n": int(support[i])}
                      for i, c in enumerate(CLASSES)},
    }


def family_bootstrap(test, pred, rounds=2000):
    """95% intervals from resampling whole families within each class: related flows are not independent."""
    rng = np.random.default_rng(SEED)
    truth = test["category"].to_numpy()
    groups = {c: [np.flatnonzero((truth == c) & (test["family"] == f).to_numpy())
                  for f in test.loc[test["category"] == c, "family"].unique()] for c in CLASSES}
    draws = []
    for _ in range(rounds):
        rows = np.concatenate([families[i] for families in groups.values()
                               for i in rng.integers(0, len(families), len(families))])
        m = metrics(truth[rows], pred[rows])
        draws.append([m["accuracy"], m["macro_f1"], m["benign_false_positive_rate"],
                      *[m["per_class"][c]["f1"] for c in CLASSES]])
    low, high = np.percentile(draws, [2.5, 97.5], axis=0)
    names = ["accuracy", "macro_f1", "benign_false_positive_rate", *[f"f1_{c}" for c in CLASSES]]
    return ({n: [round(float(a), 4), round(float(b), 4)] for n, a, b in zip(names, low, high)},
            {c: len(f) for c, f in groups.items()})


def plot_confusion(matrix, path):
    share = matrix / matrix.sum(axis=1, keepdims=True)
    ramp = LinearSegmentedColormap.from_list("blue", ["#ffffff", "#cce3fd", "#519ced", "#1757ac"])
    plt.rcParams["font.family"] = ["Segoe UI", "DejaVu Sans"]
    fig, ax = plt.subplots(figsize=(5.6, 4.6), dpi=200)
    ax.pcolormesh(share, cmap=ramp, vmin=0, vmax=1, edgecolors="#ffffff", linewidth=2)
    for i in range(len(CLASSES)):
        for j in range(len(CLASSES)):
            ink = "#ffffff" if share[i, j] > 0.6 else "#191919"
            ax.text(j + 0.5, i + 0.44, f"{matrix[i, j]:,}", ha="center", va="center", color=ink, fontsize=13)
            ax.text(j + 0.5, i + 0.70, f"{share[i, j]:.1%}", ha="center", va="center", color=ink, fontsize=8.5)
    ticks = np.arange(len(CLASSES)) + 0.5
    ax.set_xticks(ticks, [NAMES[c] for c in CLASSES])
    ax.set_yticks(ticks, [NAMES[c] for c in CLASSES])
    ax.invert_yaxis()
    ax.tick_params(length=0, labelsize=10, colors="#191919")
    ax.set_xlabel("Predicted class", color="#666666")
    ax.set_ylabel("True class", color="#666666")
    ax.set_title("Detector on the held-out test set\n", loc="left", fontsize=12, color="#191919")
    ax.text(0, -0.12, "Distinct behaviours, with share of each true class", fontsize=9, color="#666666")
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.tight_layout()
    fig.savefig(path, facecolor="#ffffff")
    plt.close(fig)


def predict_frame(bundle, features):
    scores = bundle["model"].predict_proba(bundle["preprocessor"].transform(features))
    out = pd.DataFrame(scores, columns=[f"score_{c}" for c in bundle["classes"]])
    out.insert(0, "case_id", features["case_id"].to_numpy())
    out.insert(1, "predicted_class", np.array(bundle["classes"])[scores.argmax(axis=1)])
    out["model_id"] = bundle["model_id"]
    return out


def export_for_agent(bundle):
    """Test and unseen-attack cases mixed in one file, with nothing that says which is which."""
    AGENT_DATA.mkdir(parents=True, exist_ok=True)
    cases = pd.concat([pd.read_parquet(PROCESSED / f"features_{n}.parquet") for n in ("test", "unseen")])
    cases = cases.drop(columns=HIDDEN_FROM_AGENT).sort_values("case_id").reset_index(drop=True)
    cases = cases[["case_id", *[c for c in cases.columns if c != "case_id"]]]
    cases.to_parquet(AGENT_DATA / "cases.parquet", index=False)
    predict_frame(bundle, cases).to_parquet(AGENT_DATA / "detector_predictions.parquet", index=False)
    shutil.copyfile(PROCESSED / "benign_reference.json", AGENT_DATA / "benign_reference.json")
    return len(cases)


def main():
    REPORT_12.mkdir(parents=True, exist_ok=True)
    bundle = joblib.load(MODELS / "detector.joblib")
    first_scored = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if RESULT.exists():
        previous = json.loads(RESULT.read_text(encoding="utf-8"))
        if previous["model_id"] != bundle["model_id"]:
            raise SystemExit(f"Test set already used for {previous['model_id']}; refusing to score another model.")
        first_scored = previous["first_scored_utc"]

    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")
    test = load("test", labels)
    frame = predict_frame(bundle, test)
    truth, pred = test["category"].to_numpy(), frame["predicted_class"].to_numpy()
    top = frame[[f"score_{c}" for c in bundle["classes"]]].max(axis=1).to_numpy()
    matrix = confusion_matrix(truth, pred, labels=CLASSES)
    intervals, families = family_bootstrap(test, pred)
    majority = np.full(len(truth), "benign", dtype=object)

    result = {
        "model_id": bundle["model_id"], "first_scored_utc": first_scored, "behaviours": len(test),
        **metrics(truth, pred), "confidence_intervals_95": intervals, "test_families": families,
        "confusion_matrix": {"classes": CLASSES, "rows_true_columns_predicted": matrix.tolist()},
        "majority_baseline": {k: v for k, v in metrics(truth, majority).items() if k in ("accuracy", "macro_f1")},
        "weighted_by_flows": {"accuracy": float(np.average(pred == truth, weights=test["weight"])),
                              "flows_represented": round(float(test["weight"].sum()))},
        "by_attack_type": {t: {"n": len(g), "correct": round(float((pred[g.index] == g["category"]).mean()), 4)}
                           for t, g in test.groupby("attack_type")},
        "scores": {"errors": int((pred != truth).sum()),
                   "errors_with_top_score_above_0.9": int(((pred != truth) & (top > 0.9)).sum()),
                   "correct_with_top_score_above_0.9": int(((pred == truth) & (top > 0.9)).sum())},
    }
    RESULT.write_text(json.dumps(result, indent=2, default=float), encoding="utf-8")
    plot_confusion(matrix, REPORT_12 / "confusion_matrix.png")
    wrong = test.assign(predicted=pred, top_score=top.round(4))[pred != truth]
    wrong[["case_id", "category", "attack_type", "predicted", "top_score", "multiplicity", "proto", "service",
           "conn_state", "history", "dst_port", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes", "duration"]
          ].to_csv(REPORT_12 / "test_errors_private.csv", index=False)
    exported = export_for_agent(bundle)

    print(json.dumps(result, indent=2, default=float))
    print(wrong[["case_id", "category", "attack_type", "predicted", "top_score", "proto", "service", "conn_state",
                 "history", "dst_port", "src_bytes", "dst_bytes", "duration"]].to_string(index=False))
    print(f"agent cases exported: {exported}")


if __name__ == "__main__":
    main()
