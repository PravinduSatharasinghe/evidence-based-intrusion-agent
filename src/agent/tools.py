"""The four working tools. They read only data/agent, data/knowledge and the detector file."""
import json

import joblib
import numpy as np
import pandas as pd

from config import AGENT_DATA, KNOWLEDGE, MODELS
from features import BINARY, CATEGORICAL, NUMERIC

from .knowledge import KnowledgeIndex

RARE = 0.01  # a category or flag seen in under 1% of benign flows is unusual

FOCUS = {
    "volume": ["src_bytes", "dst_bytes", "src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes",
               "src_bytes_per_pkt", "dst_bytes_per_pkt", "missed_bytes"],
    "timing": ["duration", "total_pkts_per_s"],
    "connection": ["proto", "service", "conn_state", "dst_port_group", "hist_syn", "hist_synack", "hist_src_data",
                   "hist_dst_data", "hist_src_fin", "hist_dst_fin", "hist_src_reset", "hist_dst_reset"],
    "http": ["is_GET_mthd", "http_status_error", "http_trans_depth", "is_file_transfered", "files_total_bytes"],
}
OVERVIEW = ["proto", "service", "conn_state", "dst_port_group", "duration", "src_pkts", "dst_pkts",
            "src_bytes", "dst_bytes"]


def number(value):
    """Plain Python number, rounded to four significant digits only when it has a fraction."""
    value = float(value)
    if not value.is_integer():
        value = float(f"{value:.4g}")
    return int(value) if value.is_integer() else value


class Toolbox:
    def __init__(self, cases=None, reference=None, detector=None, knowledge=None):
        cases = pd.read_parquet(AGENT_DATA / "cases.parquet") if cases is None else cases
        self.cases = cases.set_index("case_id")
        self.reference = reference or json.loads((AGENT_DATA / "benign_reference.json").read_text(encoding="utf-8"))
        self.detector = detector or joblib.load(MODELS / "detector.joblib")
        self.knowledge = knowledge or KnowledgeIndex.load(KNOWLEDGE / "passages.jsonl")

    def functions(self):
        return {"inspect_traffic": self.inspect_traffic, "run_detector": self.run_detector,
                "explain_prediction": self.explain_prediction, "retrieve_knowledge": self.retrieve_knowledge}

    def case_exists(self, case_id):
        return case_id in self.cases.index

    def _flow(self, case_id):
        if not self.case_exists(case_id):
            raise KeyError(f"no record for {case_id}")
        return self.cases.loc[[case_id]]

    # --- Inspect traffic ---------------------------------------------------

    def _compare(self, feature, value):
        """Return the benign reference as text and whether the value is unusual against it."""
        if feature in NUMERIC:
            q = self.reference["numeric_quantiles"][feature]
            return (f"98% of benign flows: {number(q['p01'])} to {number(q['p99'])}, median {number(q['p50'])}",
                    bool(value < q["p01"] or value > q["p99"]))
        if feature in BINARY:
            rate = self.reference["binary_rates"][feature]
            share = rate if value == 1 else 1 - rate
        else:
            share = self.reference["category_shares"][feature].get(value, 0.0)
        return f"same value in {share:.1%} of benign flows", share < RARE

    def inspect_traffic(self, case_id, focus="overview"):
        flow = self._flow(case_id).iloc[0]
        compared = {f: self._compare(f, flow[f]) for f in [*NUMERIC, *BINARY, *CATEGORICAL]}
        unusual = [f for f, (_, flag) in compared.items() if flag]
        shown = FOCUS.get(focus) or OVERVIEW + [f for f in unusual if f not in OVERVIEW]
        observations = [{"feature": f, "value": flow[f] if f in CATEGORICAL else number(flow[f]),
                         "benign_reference": compared[f][0], "unusual": compared[f][1]} for f in shown]
        if focus in ("overview", "connection"):
            # Shown for the analyst only: the raw values have no benign statistics of their own.
            observations += [{"feature": f, "value": flow[f] if f == "history" else int(flow[f]),
                              "benign_reference": "not compared", "unusual": False} for f in ("dst_port", "history")]
        return {"record_ids": [case_id], "focus": focus, "observations": observations, "unusual_count": len(unusual)}

    # --- Detector ----------------------------------------------------------

    def _scores(self, flow):
        features = self.detector["preprocessor"].transform(flow)
        return features, self.detector["model"].predict_proba(features)[0]

    def run_detector(self, case_id):
        _, scores = self._scores(self._flow(case_id))
        classes = self.detector["classes"]
        return {"predicted_class": classes[int(scores.argmax())],
                "class_scores": {c: round(float(s), 4) for c, s in zip(classes, scores)},
                "model_id": self.detector["model_id"]}

    # --- Explanation -------------------------------------------------------

    def explain_prediction(self, case_id, target_class=None, top_k=5):
        """Exact SHAP values of a linear model: coefficient x (value - training mean), in scaled units.

        Assumes independent features (Lundberg and Lee 2017). One-hot columns are summed
        into the field they came from, which keeps the values additive.
        """
        flow = self._flow(case_id)
        features, scores = self._scores(flow)
        classes = self.detector["classes"]
        target = target_class or classes[int(scores.argmax())]
        scaler, linear = self.detector["model"][0], self.detector["model"][-1]
        row = classes.index(target)
        by_column = linear.coef_[row] * scaler.transform(features)[0]
        totals = {}
        for column, part in zip(self.detector["preprocessor"].feature_names_, by_column):
            field = column.split("=")[0]
            totals[field] = totals.get(field, 0.0) + float(part)
        ranked = sorted(totals, key=lambda f: abs(totals[f]), reverse=True)
        base = float(linear.intercept_[row])
        return {
            "target_class": target, "method": "exact SHAP values for a linear model",
            "output_scale": f"{target} logit (before softmax); positive supports {target}, negative opposes it",
            "base_value": round(base, 3), "target_logit": round(base + sum(totals.values()), 3),
            "contributions": [{"feature": f, "value": flow[f].iloc[0] if f in CATEGORICAL else number(flow[f].iloc[0]),
                               "contribution": round(totals[f], 3),
                               "effect": f"{'supports' if totals[f] > 0 else 'opposes'} {target}"} for f in ranked[:top_k]],
            "other_features_total": round(sum(totals[f] for f in ranked[top_k:]), 3),
        }

    # --- Knowledge ---------------------------------------------------------

    def retrieve_knowledge(self, query, top_k=2):
        passages = self.knowledge.search(query, top_k)
        if not passages:
            raise LookupError("no passage matches this query; try other words")
        return {"passages": passages}
