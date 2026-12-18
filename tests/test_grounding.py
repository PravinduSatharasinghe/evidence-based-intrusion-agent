"""Grounded justification tests (Part 3.2). Hand-made results shaped like the real tool outputs.

Usage: python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent.grounding import CAUTION, ground, numbers_not_in_evidence, reference_problems  # noqa: E402

RESULTS = {
    "E1": {"tool": "inspect_traffic", "call_id": "C1", "result": {
        "record_ids": ["FLOW-09206"], "focus": "volume", "unusual_count": 2, "observations": [
            {"feature": "src_bytes", "value": 302421117, "benign_reference": "0 to 1,580 bytes (p1-p99)", "unusual": True},
            {"feature": "duration", "value": 0.0, "benign_reference": "0 to 12.3 s (p1-p99)", "unusual": False}]}},
    "E2": {"tool": "run_detector", "call_id": "C2", "result": {
        "predicted_class": "dos", "model_id": "netslab-ids-test",
        "class_scores": {"benign": 0.0011, "bruteforce": 0.0001, "dos": 0.9987, "web": 0.0001}}},
    "E3": {"tool": "explain_prediction", "call_id": "C3", "result": {
        "target_class": "dos", "method": "exact linear SHAP", "output_scale": "log-odds (logit) of dos",
        "base_value": -1.25, "target_logit": 7.75, "other_features_total": 0.5, "contributions": [
            {"feature": "src_bytes", "value": 302421117, "contribution": 6.0, "effect": "supports dos"},
            {"feature": "conn_state", "value": "S0", "contribution": 3.5, "effect": "supports dos"},
            {"feature": "dst_port", "value": 80, "contribution": -1.0, "effect": "opposes dos"}]}},
    "E4": {"tool": "retrieve_knowledge", "call_id": "C4", "result": {"passages": [
        {"passage_id": "T1498-P1", "text": "Adversaries may flood a network.", "source_title": "MITRE ATT&CK T1498",
         "source_reference": "https://attack.mitre.org/techniques/T1498/", "relevance": 7.1}]}},
}


def assessment(decision="attack", **changes):
    return {
        "case_id": "FLOW-09206", "decision": decision, "suspected_class": "dos" if decision == "attack" else None,
        "severity": "high" if decision == "attack" else "none", "certainty": "medium",
        "observed_behaviour": [{"evidence_id": "E1", "feature": "src_bytes",
                                "meaning": "Far more bytes than any benign flow sends."}],
        "model_evidence": {"evidence_id": "E3", "supporting": ["src_bytes", "conn_state"], "opposing": ["dst_port"],
                           "meaning": "The volume drives the dos score."},
        "source_citations": [{"passage_id": "T1498-P1", "evidence_id": "E4",
                              "how_it_relates": "A flood sends this kind of volume."}],
        "justification": "The volume is far beyond benign traffic and the detector agrees.",
        "alternative_explanations": ["A large legitimate transfer."], "limitations": ["Only one flow was seen."],
        "recommended_response": "Rate-limit the source and review the host.", **changes}


class Grounding(unittest.TestCase):
    def test_facts_come_from_the_results_not_the_agent(self):
        g = ground(assessment(), RESULTS)
        seen = g["observed_behaviour"][0]
        self.assertEqual((seen["value"], seen["benign_reference"], seen["unusual"], seen["record_ids"]),
                         (302421117, "0 to 1,580 bytes (p1-p99)", True, ["FLOW-09206"]))
        model = g["model_evidence"]
        self.assertEqual((model["explained_class"], model["output_scale"], model["base_value"]),
                         ("dos", "log-odds (logit) of dos", -1.25))
        self.assertEqual([c["contribution"] for c in model["supporting"] + model["opposing"]], [6.0, 3.5, -1.0])
        self.assertEqual(model["caution"], CAUTION)
        source = g["security_interpretation"][0]
        self.assertEqual((source["source_title"], source["source_reference"]),
                         ("MITRE ATT&CK T1498", "https://attack.mitre.org/techniques/T1498/"))
        self.assertEqual(g["detector"]["top_score"], 0.9987)

    def test_score_and_certainty_are_kept_apart(self):
        g = ground(assessment(), RESULTS)
        self.assertEqual(g["uncertainty"]["certainty"], "medium")
        self.assertIn("0.9987", g["uncertainty"]["score_and_certainty"])
        self.assertIn("classifier's output", g["uncertainty"]["score_and_certainty"])

    def test_conflicting_evidence_is_listed(self):
        attack = ground(assessment(), RESULTS, ["the explanation and the observations disagree."])
        self.assertIn("Harness note: the explanation and the observations disagree.",
                      attack["uncertainty"]["conflicting_evidence"])
        self.assertTrue(any("dst_port" in c and "opposes dos" in c for c in attack["uncertainty"]["conflicting_evidence"]))
        benign = ground(assessment("benign"), RESULTS)["uncertainty"]["conflicting_evidence"]
        self.assertTrue(any("predicts dos" in c for c in benign))
        self.assertTrue(any("src_bytes = 302421117 is unusual" in c for c in benign))

    def test_harness_assessment_grounds_without_references(self):
        stopped = assessment("insufficient_evidence", observed_behaviour=[], model_evidence=None, source_citations=[],
                             certainty="low", severity="undetermined")
        g = ground(stopped, RESULTS)
        self.assertEqual((g["observed_behaviour"], g["model_evidence"], g["security_interpretation"]), ([], None, []))
        self.assertEqual(reference_problems(stopped, RESULTS, require_model_evidence=False), [])
        self.assertTrue(reference_problems(stopped, RESULTS))  # an agent must describe the explanation

    def test_numbers_are_checked_only_in_the_agents_text(self):
        stopped = assessment("insufficient_evidence", certainty="low", severity="undetermined",
                             justification="The investigation stopped: LLM unavailable (HTTP 500).")
        self.assertEqual(ground(stopped, RESULTS)["numbers_not_in_evidence"], [{"field": "justification",
                                                                                "number": "500"}])
        self.assertEqual(ground(stopped, RESULTS, written_by_agent=False)["numbers_not_in_evidence"], [])


class Numbers(unittest.TestCase):
    def flagged(self, text):
        return [n["number"] for n in numbers_not_in_evidence(assessment(justification=text), RESULTS)]

    def test_a_misread_value_is_flagged(self):
        """The real error from Part 3.1: 302,421,117 bytes written as 30 million."""
        self.assertEqual(self.flagged("It sent 30 million bytes in one flow."), ["30 million"])

    def test_values_as_the_results_give_them_are_accepted(self):
        for text in ("It sent 302,421,117 bytes.", "It sent 302421117 bytes, about 302 million.",
                     "The dos score is 0.9987, or 99.9%.", "The benign range is 0 to 1,580 bytes.",
                     "Evidence E3 for FLOW-09206 and passage T1498-P1.", "The logit is 7.75.",
                     "dst_port opposes dos (-1.0) and the base value is -1.25."):
            self.assertEqual(self.flagged(text), [], text)

    def test_every_agent_text_is_checked(self):
        a = assessment(alternative_explanations=["A backup that sent 5 GB."],
                       model_evidence={**assessment()["model_evidence"], "meaning": "Score of 42 for dos."})
        self.assertEqual({n["field"] for n in numbers_not_in_evidence(a, RESULTS)},
                         {"alternative_explanations 1", "model_evidence"})


if __name__ == "__main__":
    unittest.main()
