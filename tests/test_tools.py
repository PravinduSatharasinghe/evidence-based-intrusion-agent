"""Tests of the four working tools on the real cases, detector and passages (Part 2.2).

Usage: python -m unittest discover -s tests -v
"""
import json
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent.harness import Harness  # noqa: E402
from agent.schemas import TOOL_SPECS  # noqa: E402
from agent.tools import Toolbox  # noqa: E402
from config import AGENT_DATA, KNOWLEDGE  # noqa: E402
from test_harness import ScriptedLLM, call, finish  # noqa: E402

BOX = Toolbox()
SAMPLE = list(BOX.cases.sample(40, random_state=1).index)


def use(tool, **arguments):
    """Call a tool the way the harness does: validated input, validated output."""
    spec = TOOL_SPECS[tool]
    raw = BOX.functions()[tool](**spec.input_model(**arguments).model_dump())
    return spec.output_model.model_validate(raw)


class InspectTraffic(unittest.TestCase):
    def test_values_are_the_recorded_ones(self):
        for case in SAMPLE:
            for seen in use("inspect_traffic", case_id=case, focus="volume").observations:
                self.assertAlmostEqual(seen.value, BOX.cases.at[case, seen.feature], delta=abs(seen.value) * 1e-3)

    def test_unusual_flag_follows_the_benign_range(self):
        quantiles = BOX.reference["numeric_quantiles"]["src_pkts"]
        self.assertTrue(BOX._compare("src_pkts", quantiles["p99"] + 1)[1])
        self.assertFalse(BOX._compare("src_pkts", quantiles["p50"])[1])
        self.assertTrue(BOX._compare("service", "never seen")[1])

    def test_focus_changes_the_fields_but_not_the_count(self):
        results = [use("inspect_traffic", case_id=SAMPLE[0], focus=f) for f in ("overview", "volume", "timing", "connection", "http")]
        self.assertEqual(len({r.unusual_count for r in results}), 1)
        self.assertEqual(len({tuple(o.feature for o in r.observations) for r in results}), 5)

    def test_overview_shows_every_unusual_value(self):
        for case in SAMPLE:
            result = use("inspect_traffic", case_id=case)
            self.assertEqual(sum(o.unusual for o in result.observations), result.unusual_count)


class Detector(unittest.TestCase):
    def test_matches_the_exported_predictions(self):
        exported = pd.read_parquet(AGENT_DATA / "detector_predictions.parquet").set_index("case_id")
        for case in SAMPLE:
            result = use("run_detector", case_id=case)
            self.assertEqual(result.predicted_class, exported.at[case, "predicted_class"])
            self.assertEqual(result.model_id, exported.at[case, "model_id"])
            for name, score in result.class_scores.items():
                self.assertAlmostEqual(score, exported.at[case, f"score_{name}"], places=4)


class Explanation(unittest.TestCase):
    def test_contribution_equals_the_effect_of_removing_the_feature(self):
        """Independent check: set one feature to its training mean and re-run the model."""
        scaler, linear = BOX.detector["model"][0], BOX.detector["model"][-1]
        names = [c.split("=")[0] for c in BOX.detector["preprocessor"].feature_names_]
        for case in SAMPLE:
            result = use("explain_prediction", case_id=case, top_k=3)
            row = BOX.detector["classes"].index(result.target_class)
            features, _ = BOX._scores(BOX._flow(case))
            scaled = scaler.transform(features)
            full = linear.decision_function(scaled)[0][row]
            self.assertAlmostEqual(result.target_logit, full, places=2)
            for part in result.contributions:
                self.assertEqual(part.effect, f"{'supports' if part.contribution > 0 else 'opposes'} {result.target_class}")
                without = np.where([n == part.feature for n in names], 0.0, scaled)
                self.assertAlmostEqual(part.contribution, full - linear.decision_function(without)[0][row], places=2)

    def test_parts_add_up(self):
        for case in SAMPLE:
            r = use("explain_prediction", case_id=case, target_class="dos")
            total = r.base_value + sum(c.contribution for c in r.contributions) + r.other_features_total
            self.assertAlmostEqual(total, r.target_logit, delta=0.005)
            self.assertEqual(r.target_class, "dos")


class Knowledge(unittest.TestCase):
    def test_every_passage_is_citable(self):
        manifest = json.loads((KNOWLEDGE / "sources.json").read_text(encoding="utf-8"))
        ids = [p["passage_id"] for p in BOX.knowledge.passages]
        self.assertEqual(len(ids), len(set(ids)))
        for p in BOX.knowledge.passages:
            self.assertIn(p["passage_id"].rsplit("-", 1)[0], manifest)
            self.assertTrue(p["text"] and p["source_title"] and p["source_reference"].startswith("https://"))

    def test_search_is_ranked_and_repeatable(self):
        first, second = (use("retrieve_knowledge", query="ssh password guessing", top_k=3) for _ in range(2))
        self.assertEqual(first, second)
        self.assertEqual(first.passages[0].passage_id.split("-")[0][:5], "T1110")
        scores = [p.relevance for p in first.passages]
        self.assertEqual(scores, sorted(scores, reverse=True))


class Safety(unittest.TestCase):
    def test_no_label_or_address_is_available(self):
        forbidden = {"label", "family", "weight", "class", "split", "partition", "dst_ip", "src_ip", "uid", "attack_type"}
        self.assertFalse(forbidden & {c.lower() for c in BOX.cases.columns})

    def test_failures_are_errors_not_empty_results(self):
        with self.assertRaises(KeyError):
            use("inspect_traffic", case_id="FLOW-99999")
        with self.assertRaises(LookupError):
            use("retrieve_knowledge", query="zzzz qqqq")
        with self.assertRaises(ValueError):
            use("explain_prediction", case_id=SAMPLE[0], top_k=11)


class Integration(unittest.TestCase):
    def test_all_four_run_inside_the_harness(self):
        """Real tools, scripted LLM: shows the wiring, not an agent's judgement."""
        case = SAMPLE[0]
        script = [call("run_detector", case_id=case), call("inspect_traffic", case_id=case),
                  call("retrieve_knowledge", query="denial of service flood"), call("explain_prediction", case_id=case),
                  finish("insufficient_evidence", case_id=case)]
        result = Harness(ScriptedLLM(script), BOX.functions(), BOX.case_exists).investigate(case)
        self.assertEqual(result.status, "completed")
        self.assertEqual([s.status for s in result.state.steps], ["ok"] * 4)


if __name__ == "__main__":
    unittest.main()
