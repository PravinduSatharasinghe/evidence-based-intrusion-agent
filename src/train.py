"""Fit the benign reference and preprocessing, then select and train the detector.

Selection rule, fixed before any score was seen: family-grouped 5-fold CV on the
training partition; among models within one standard error of the best mean
macro-F1, take the smallest on disk. Validation data only confirms the choice.
The test partition is not opened by this script.

Usage: python src/train.py
"""
import hashlib
import io
import json
import platform
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from lightgbm import LGBMClassifier
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from config import MODEL_CLASSES as CLASSES, MODELS, PROCESSED, REPORTS, SEED
from features import BINARY, CATEGORICAL, NUMERIC, FlowPreprocessor

BAL = {"class_weight": "balanced", "random_state": SEED}

CANDIDATES = {
    "majority_class": lambda: DummyClassifier(strategy="most_frequent"),
    "logistic_regression": lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, **BAL)),
    "decision_tree": lambda: DecisionTreeClassifier(min_samples_leaf=3, **BAL),
    "random_forest": lambda: RandomForestClassifier(200, min_samples_leaf=2, n_jobs=4, **BAL),
    "extra_trees": lambda: ExtraTreesClassifier(200, min_samples_leaf=2, n_jobs=4, **BAL),
    "lightgbm": lambda: LGBMClassifier(n_estimators=200, num_leaves=15, learning_rate=0.05,
                                       min_child_samples=10, n_jobs=4, verbose=-1,
                                       deterministic=True, force_row_wise=True, **BAL),
}

HTTP_FIELDS = ["is_GET_mthd", "http_status_error", "is_file_transfered", "http_trans_depth", "files_total_bytes"]
ABLATIONS = {
    "all_features": [],
    "no_port_group": ["dst_port_group"],
    "no_service": ["service"],
    "no_port_or_service": ["dst_port_group", "service"],
    "no_http_fields": HTTP_FIELDS,
    "no_duration_or_rate": ["duration", "total_pkts_per_s"],
}


def load(split, labels):
    features = pd.read_parquet(PROCESSED / f"features_{split}.parquet")
    merged = features.merge(labels, on="case_id", how="left", validate="one_to_one")
    assert merged["category"].notna().all() and (merged["split"] == split).all()
    return merged


def macro_f1(y, pred):
    return f1_score(y, pred, labels=CLASSES, average="macro", zero_division=0)


def grouped_cv(df, make_model, drop=()):
    """Preprocessing is refitted inside every fold."""
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    scores = []
    for fit_idx, held_idx in folds.split(df, df["category"], df["family"]):
        fit, held = df.iloc[fit_idx], df.iloc[held_idx]
        pre = FlowPreprocessor(drop=drop).fit(fit)
        model = make_model().fit(pre.transform(fit), fit["category"])
        scores.append(macro_f1(held["category"], model.predict(pre.transform(held))))
    return np.array(scores)


def size_kb(model):
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    return round(buffer.tell() / 1024, 1)


def benign_reference():
    """Distribution of benign flows from training families, repeats included."""
    flows = pd.read_parquet(PROCESSED / "benign_reference_flows.parquet")
    quantiles = [0.01, 0.05, 0.25, 0.5, 0.75, 0.95, 0.99]
    return {
        "description": "Benign flows at observation point 172.31.0.134 whose behaviour family is in the "
                       "training partition. Repeated flows are counted.",
        "flows": len(flows),
        "numeric_quantiles": {c: {f"p{int(q * 100):02d}": float(v) for q, v in flows[c].quantile(quantiles).items()}
                              for c in NUMERIC},
        "binary_rates": {c: float(flows[c].mean()) for c in BINARY},
        "category_shares": {c: flows[c].value_counts(normalize=True).round(5).to_dict() for c in CATEGORICAL},
    }


def main():
    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")
    train, val = load("train", labels), load("val", labels)
    assert not set(train["family"]) & set(val["family"])

    reference = benign_reference()
    (PROCESSED / "benign_reference.json").write_text(json.dumps(reference, indent=2), encoding="utf-8")

    pre = FlowPreprocessor().fit(train)
    X_train, X_val = pre.transform(train), pre.transform(val)
    y_train, y_val = train["category"], val["category"]

    rows = []
    for name, make in CANDIDATES.items():
        cv = grouped_cv(train, make)
        start = time.perf_counter()
        model = make().fit(X_train, y_train)
        fit_s = time.perf_counter() - start
        one = X_val.iloc[[0]]
        model.predict_proba(one)
        start = time.perf_counter()
        for _ in range(20):
            model.predict_proba(one)
        rows.append({
            "model": name, "cv_macro_f1": cv.mean(), "cv_se": cv.std(ddof=1) / np.sqrt(len(cv)),
            "cv_min": cv.min(), "cv_max": cv.max(), "val_macro_f1": macro_f1(y_val, model.predict(X_val)),
            "fit_s": fit_s, "single_flow_ms": (time.perf_counter() - start) / 20 * 1000, "size_kb": size_kb(model),
        })
    table = pd.DataFrame(rows)
    best = table.loc[table["cv_macro_f1"].idxmax()]
    eligible = table[table["cv_macro_f1"] >= best["cv_macro_f1"] - best["cv_se"]]
    chosen = eligible.loc[eligible["size_kb"].idxmin(), "model"]
    table.round(4).to_csv(REPORTS / "model_comparison.csv", index=False)
    print(table.round(3).to_string(index=False))
    print(f"\nbest CV: {best['model']}; chosen by the one-standard-error rule: {chosen}")

    ablation = []
    for name, drop in ABLATIONS.items():
        cv = grouped_cv(train, CANDIDATES[chosen], drop)
        ablation.append({"features": name, "cv_macro_f1": cv.mean(), "cv_se": cv.std(ddof=1) / np.sqrt(5)})
    ablation = pd.DataFrame(ablation).round(4)
    ablation.to_csv(REPORTS / "feature_ablation.csv", index=False)
    print("\n" + ablation.to_string(index=False))

    model = CANDIDATES[chosen]().fit(X_train, y_train)
    pred = model.predict(X_val)
    per_class = f1_score(y_val, pred, labels=CLASSES, average=None, zero_division=0)
    matrix = confusion_matrix(y_val, pred, labels=CLASSES)

    data_hash = hashlib.sha256((PROCESSED / "features_train.parquet").read_bytes()).hexdigest()[:8]
    model_id = f"netslab-ids-{chosen}-v2-{data_hash}"
    joblib.dump({"model_id": model_id, "model": model, "preprocessor": pre, "classes": list(model.classes_)},
                MODELS / "detector.joblib", compress=3)
    card = {
        "model_id": model_id, "algorithm": chosen, "parameters": json.loads(json.dumps(model.get_params(), default=str)),
        "classes": CLASSES, "features": pre.feature_names_, "train_behaviours": len(train), "seed": SEED,
        "validation": {"macro_f1": macro_f1(y_val, pred), "per_class_f1": dict(zip(CLASSES, per_class.round(4))),
                       "confusion_matrix_rows_true": matrix.tolist()},
        "size_kb": (MODELS / "detector.joblib").stat().st_size / 1024,
        "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
                     "numpy": np.__version__, "pandas": pd.__version__},
    }
    (MODELS / "detector_card.json").write_text(json.dumps(card, indent=2), encoding="utf-8")
    print(f"\n{model_id}\nvalidation macro-F1 {card['validation']['macro_f1']:.4f}", card["validation"]["per_class_f1"])
    print(pd.DataFrame(matrix, index=[f"true_{c}" for c in CLASSES], columns=CLASSES).to_string())


if __name__ == "__main__":
    main()
