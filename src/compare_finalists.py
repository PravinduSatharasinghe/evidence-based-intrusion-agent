"""Robustness of the two leading detectors, beyond macro-F1. The test partition is not read.

Usage: python src/compare_finalists.py
"""
import json

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedGroupKFold

from config import MODEL_CLASSES, PROCESSED, REPORTS
from features import FlowPreprocessor
from train import CANDIDATES, load

FINALISTS = ["logistic_regression", "lightgbm"]


def fit(df, name):
    pre = FlowPreprocessor().fit(df)
    model = CANDIDATES[name]().fit(pre.transform(df), df["category"])
    return lambda x: model.predict(pre.transform(x)), lambda x: model.predict_proba(pre.transform(x))


def main():
    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")
    train, val = load("train", labels), load("val", labels)
    dev = pd.concat([train, val], ignore_index=True)
    ambient = pd.read_parquet(PROCESSED / "ambient_unverified.parquet")
    unseen = pd.read_parquet(PROCESSED / "features_unseen.parquet")
    out = {}
    for name in FINALISTS:
        folds = []
        for seed in range(1, 11):  # the same 50 grouped folds for both models
            cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
            for a, b in cv.split(train, train["category"], train["family"]):
                truth, pred = train["category"].iloc[b], fit(train.iloc[a], name)[0](train.iloc[b])
                folds.append([f1_score(truth, pred, labels=MODEL_CLASSES, average="macro", zero_division=0),
                              (pred[truth == "benign"] != "benign").mean()])
        folds = np.array(folds)
        predict, scores = fit(train, name)
        pred_val, top = predict(val), scores(unseen).max(axis=1)
        is_benign = val["category"] == "benign"
        late = (dev["category"] == "benign") & (dev["row_id"] > 1_660_000)
        recall = {}
        for kind in sorted(dev.loc[dev["category"] != "benign", "attack_type"].unique()):
            mask = dev["attack_type"] == kind
            recall[kind] = round(float((fit(dev[~mask], name)[0](dev[mask]) != "benign").mean()), 3)
        out[name] = {
            "cv50_macro_f1": folds[:, 0].mean(), "cv50_macro_f1_sd": folds[:, 0].std(ddof=1),
            "cv50_benign_fpr": folds[:, 1].mean(), "cv50_fold_macro_f1": folds[:, 0].round(4).tolist(),
            "val_errors": int((pred_val != val["category"]).sum()),
            "val_benign_fpr": float((pred_val[is_benign] != "benign").mean()),
            "later_benign_fpr": float((fit(dev[~late], name)[0](dev[late]) != "benign").mean()),
            "ambient_called_attack": float((predict(ambient) != "benign").mean()),
            "probe_called_benign": float((predict(unseen) == "benign").mean()),
            "probe_top_score_above_0.9": float((top > 0.9).mean()),
            "unseen_type_any_attack_recall": recall, "unseen_type_mean_recall": float(np.mean(list(recall.values())))}
    a, b = (np.array(out[n]["cv50_fold_macro_f1"]) for n in FINALISTS)
    out["paired_folds"] = {"lightgbm_better": int((b > a).sum()), "equal": int((a == b).sum()),
                           "logistic_better": int((a > b).sum()), "mean_difference": float((b - a).mean())}
    (REPORTS / "finalist_comparison.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    for name in FINALISTS:
        print(name, json.dumps({k: v for k, v in out[name].items() if k != "cv50_fold_macro_f1"}, indent=1))
    print(out["paired_folds"])


if __name__ == "__main__":
    main()
