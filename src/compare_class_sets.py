"""Compare the five-class task with a four-class task that leaves out Probe.

Both use the same partitions, candidates and grouped CV. The test partition is
only counted, never scored.

Usage: python src/compare_class_sets.py
"""
import json

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.model_selection import StratifiedGroupKFold

from config import PROCESSED, REPORTS
from features import FlowPreprocessor
from train import CANDIDATES

SETS = {
    "with_probe": ["benign", "bruteforce", "dos", "probe", "web"],
    "without_probe": ["benign", "bruteforce", "dos", "web"],
}
SEEDS = [1, 2, 3]


def load_with_probe(split, labels):
    files = [PROCESSED / f"features_{split}.parquet", PROCESSED / "features_unseen.parquet"]
    merged = pd.concat([pd.read_parquet(f) for f in files]).merge(labels, on="case_id", validate="one_to_one")
    return merged[merged["split"] == split].sort_values("case_id").reset_index(drop=True)


def cross_validate(df, classes, name, drop=()):
    """Repeated family-grouped CV; returns macro-F1, per-class F1 and benign FPR per fold."""
    folds_out = []
    for seed in SEEDS:
        folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
        for fit_idx, held_idx in folds.split(df, df["category"], df["family"]):
            fit, held = df.iloc[fit_idx], df.iloc[held_idx]
            pre = FlowPreprocessor(drop=drop).fit(fit)
            pred = CANDIDATES[name]().fit(pre.transform(fit), fit["category"]).predict(pre.transform(held))
            truth = held["category"].to_numpy()
            per = f1_score(truth, pred, labels=classes, average=None, zero_division=0)
            folds_out.append([per.mean(), (pred[truth == "benign"] != "benign").mean(), *per])
    return np.array(folds_out)


def shared_behaviour_flows(labels, classes):
    """Flows whose exact behaviour also occurs under another class in the set."""
    sub = labels[labels["category"].isin(classes)]
    shared = sub.groupby("behaviour")["category"].transform("nunique") > 1
    return {"behaviours": int(shared.sum()), "flows_represented": int(sub.loc[shared, "multiplicity"].sum())}


def main():
    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")
    train, val = load_with_probe("train", labels), load_with_probe("val", labels)
    out = {}
    for set_name, classes in SETS.items():
        tr, va = train[train["category"].isin(classes)], val[val["category"].isin(classes)]
        entry = {"partition_sizes": labels[labels["category"].isin(classes)].groupby(["split", "category"]).size()
                 .unstack(fill_value=0).to_dict("index"),
                 "identical_across_classes": shared_behaviour_flows(labels, classes), "models": {}}
        runs = [(m, "all", ()) for m in ("logistic_regression", "decision_tree", "random_forest", "lightgbm")]
        runs += [("lightgbm", "no_port_group", ("dst_port_group",)),
                 ("lightgbm", "no_port_or_service", ("dst_port_group", "service"))]
        for name, tag, drop in runs:
            cv = cross_validate(tr, classes, name, drop)
            pre = FlowPreprocessor(drop=drop).fit(tr)
            pred = CANDIDATES[name]().fit(pre.transform(tr), tr["category"]).predict(pre.transform(va))
            per = f1_score(va["category"], pred, labels=classes, average=None, zero_division=0)
            entry["models"][f"{name}/{tag}"] = {
                "cv_macro_f1": cv[:, 0].mean(), "cv_sd": cv[:, 0].std(ddof=1), "cv_worst_fold": cv[:, 0].min(),
                "cv_benign_fpr": cv[:, 1].mean(), "cv_per_class_f1": dict(zip(classes, cv[:, 2:].mean(0).round(3))),
                "val_macro_f1": per.mean(), "val_benign_fpr": (pred[va["category"] == "benign"] != "benign").mean(),
                "val_errors": int((pred != va["category"]).sum())}
        out[set_name] = entry
    # A detector that never saw Probe still has to answer when it meets one.
    known = train[train["category"] != "probe"]
    unseen = pd.concat([train, val])[lambda d: d["category"] == "probe"]
    pre = FlowPreprocessor().fit(known)
    model = CANDIDATES["lightgbm"]().fit(pre.transform(known), known["category"])
    scores = model.predict_proba(pre.transform(unseen)).max(axis=1)
    out["without_probe"]["probe_as_unknown_class"] = {
        "n": len(unseen), "called": pd.Series(model.predict(pre.transform(unseen))).value_counts().to_dict(),
        "median_top_score": float(np.median(scores)), "share_with_top_score_above_0.9": float((scores > 0.9).mean())}
    print(out["without_probe"]["probe_as_unknown_class"])
    shared = labels.groupby("behaviour")["category"].agg(lambda c: "+".join(sorted(set(c))))
    mixed = labels.assign(pair=labels["behaviour"].map(shared))[lambda d: d["pair"].str.contains("+", regex=False)]
    out["with_probe"]["identical_pairs"] = mixed.groupby(["pair", "category"])["multiplicity"].sum().unstack(fill_value=0).to_dict("index")
    print(out["with_probe"]["identical_pairs"])
    (REPORTS / "class_set_comparison.json").write_text(json.dumps(out, indent=2, default=float), encoding="utf-8")
    for set_name, entry in out.items():
        print(f"\n== {set_name}", entry["identical_across_classes"])
        print(pd.DataFrame(entry["partition_sizes"]).T.to_string())
        print(pd.DataFrame(entry["models"]).T.drop(columns="cv_per_class_f1").astype(float).round(3).to_string())
        print({k: v["cv_per_class_f1"] for k, v in entry["models"].items() if k.startswith("lightgbm")})


if __name__ == "__main__":
    main()
