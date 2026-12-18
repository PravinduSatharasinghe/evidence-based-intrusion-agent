"""Try to falsify the Step 1 result. Reads no test-set score.

Usage: python src/review_step1.py
"""
import json

import joblib
import numpy as np
import pandas as pd

from config import LABEL_COLUMNS, MODELS, PROCESSED, REPORTS, SEED
from features import NUMERIC, FlowPreprocessor
from prepare import behaviour_key
from train import CANDIDATES, CLASSES, load, macro_f1


def fit_predict(fit, held, name):
    pre = FlowPreprocessor().fit(fit)
    model = CANDIDATES[name]().fit(pre.transform(fit), fit["category"])
    return model.predict(pre.transform(held))


def main():
    out = {}
    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")
    bundle = joblib.load(MODELS / "detector.joblib")
    name = json.loads((MODELS / "detector_card.json").read_text(encoding="utf-8"))["algorithm"]
    train, val = load("train", labels), load("val", labels)
    dev = pd.concat([train, val], ignore_index=True)

    # 1. Partition integrity and hidden-label exposure.
    parts = {s: labels[labels["split"] == s] for s in ("train", "val", "test")}
    exposed = {}
    for split in [*parts, "unseen"]:
        cols = pd.read_parquet(PROCESSED / f"features_{split}.parquet").columns
        exposed[split] = sorted(set(cols) & {*LABEL_COLUMNS, "category", "uid", "row_id", "src_ip", "family", "behaviour"})
    out["integrity"] = {
        "families_shared_between_partitions": sum(
            len(set(parts[a]["family"]) & set(parts[b]["family"]))
            for a, b in [("train", "val"), ("train", "test"), ("val", "test")]),
        "duplicate_case_ids": int(labels["case_id"].duplicated().sum()),
        "identifier_or_label_columns_in_feature_files": exposed,
        "case_number_vs_row_order_correlation": round(float(
            labels["case_id"].str[5:].astype(int).corr(labels["row_id"], method="spearman")), 4),
        "label_like_model_features": [f for f in bundle["preprocessor"].feature_names_
                                      if any(k in f for k in ("attack", "traffic", "_ip=", "uid", "row"))],
    }

    # 2. Shuffled labels must destroy performance.
    rng = np.random.default_rng(SEED)
    chance = [macro_f1(val["category"], fit_predict(train.assign(category=rng.permutation(train["category"])), val, name))
              for _ in range(20)]
    out["shuffled_label_val_macro_f1"] = {"mean": np.mean(chance), "min": np.min(chance), "max": np.max(chance)}

    # 3. Benign traffic from captures the model never saw. The CSV keeps benign rows in
    #    capture order, with a gap where the join-inflated rows sit.
    benign = dev["category"] == "benign"
    late = benign & (dev["row_id"] > 1_660_000)
    pred = fit_predict(dev[~late], dev[late], name)
    out["unseen_benign_captures"] = {"flows": int(late.sum()), "false_positive_rate": float((pred != "benign").mean()),
                                     "called": pd.Series(pred).value_counts().to_dict()}

    # 4. Attack types the model never saw: is the flow at least called an attack?
    held_out = {}
    for kind in sorted(dev.loc[~benign, "attack_type"].unique()):
        mask = dev["attack_type"] == kind
        if dev.loc[~mask, "category"].nunique() < len(CLASSES):
            continue
        pred = fit_predict(dev[~mask], dev[mask], name)
        held_out[kind] = {"true_class": dev.loc[mask, "category"].iloc[0], "n": int(mask.sum()),
                          "recall_correct_class": round(float((pred == dev.loc[mask, "category"]).mean()), 3),
                          "recall_any_attack": round(float((pred != "benign").mean()), 3)}
    out["unseen_attack_types"] = held_out

    # 5. Background flows recorded during attacks, never used in training.
    ambient = pd.read_parquet(PROCESSED / "ambient_unverified.parquet")
    pred = pd.Series(bundle["model"].predict(bundle["preprocessor"].transform(ambient)))
    groups = ambient["service"] + "/" + ambient["proto"] + "/" + ambient["conn_state"]
    flagged = (pred != "benign").groupby(groups).agg(["mean", "size"]).sort_values("size", ascending=False).head(12)
    out["ambient_background"] = {
        "flows": len(ambient), "share_called_attack": float((pred != "benign").mean()),
        "called": pred.value_counts().to_dict(),
        "by_service_proto_state": {k: {"flows": int(r["size"]), "share_called_attack": round(r["mean"], 3)}
                                   for k, r in flagged.iterrows()}}

    # 6. What a naive random split of the same development flows would have shown.
    flows = pd.read_parquet(PROCESSED / "dev_flows_private.parquet").sample(60_000, random_state=SEED)
    flows = flows.reset_index(drop=True)
    mask = rng.random(len(flows)) < 0.2
    twin = behaviour_key(flows)
    pred = fit_predict(flows[~mask], flows[mask], name)
    out["naive_random_split"] = {
        "note": "60,000 real development flows, repeats included, split at random 80/20.",
        "held_flows": int(mask.sum()), "held_flows_with_a_twin_in_training": float(twin[mask].isin(set(twin[~mask])).mean()),
        "accuracy": float((pred == flows.loc[mask, "category"]).mean()),
        "macro_f1": macro_f1(flows.loc[mask, "category"], pred)}

    # 7. Probe: an attack class the detector was never taught.
    unseen = pd.read_parquet(PROCESSED / "features_unseen.parquet")
    X = bundle["preprocessor"].transform(unseen)
    top = bundle["model"].predict_proba(X).max(axis=1)
    out["unseen_probe_class"] = {
        "n": len(unseen), "called": pd.Series(bundle["model"].predict(X)).value_counts().to_dict(),
        "median_top_score": float(np.median(top)), "share_with_top_score_above_0.9": float((top > 0.9).mean())}

    # 8. Validation errors worth understanding.
    pred = bundle["model"].predict(bundle["preprocessor"].transform(val))
    wrong = val.assign(predicted=pred)[pred != val["category"]]
    keep = ["category", "attack_type", "predicted", "multiplicity", "proto", "service", "conn_state", "history",
            "dst_port", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes", "duration"]
    wrong[keep].to_csv(REPORTS / "validation_errors.csv", index=False)
    weighted = np.average(pred == val["category"], weights=val["weight"])
    out["validation"] = {"errors": len(wrong), "macro_f1": macro_f1(val["category"], pred),
                         "accuracy_weighted_by_flows": float(weighted),
                         "benign_false_positive_rate": float((pred[val["category"] == "benign"] != "benign").mean())}
    assert np.isfinite(dev[NUMERIC].to_numpy()).all()

    (REPORTS / "review.json").write_text(json.dumps(out, indent=2, default=float), encoding="utf-8")
    print(json.dumps(out, indent=2, default=float))
    print(wrong[keep].to_string(index=False))


if __name__ == "__main__":
    main()
