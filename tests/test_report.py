"""Final assessment and incident report tests (Part 3.3). Scripted LLM and stand-in tools, as in test_harness.

Usage: python -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent.harness import Harness, Limits  # noqa: E402
from agent.policy import beyond_tier, response_tier  # noqa: E402
from agent.report import build_assessment, render_report  # noqa: E402
from agent.trace import TraceRecorder, read_trace  # noqa: E402
from agent.validate import validate  # noqa: E402
from test_harness import ALL_FOUR, CASE, ScriptedLLM, finish  # noqa: E402
from test_trace import tools  # noqa: E402

ENV = {"model": {"name": "Stand-in 1B", "quantisation": "none", "licence": "MIT", "sha256": "0" * 64},
       "runtime": {"name": "none", "version": "0"}, "generation": {"device": "none"},
       "code_sha256": "1" * 64, "cases": "validation"}
CITATION = [{"passage_id": "KB-P1", "evidence_id": "E4", "how_it_relates": "The stand-in passage fits this flow."}]


def investigate(script, limits=Limits()):
    with tempfile.TemporaryDirectory() as folder:
        recorder = TraceRecorder(folder)
        with recorder:
            Harness(ScriptedLLM(script), tools(), lambda c: c == CASE, limits, recorder=recorder,
                    environment=ENV).investigate(CASE)
        events = read_trace(recorder.path)
    record = build_assessment(events, validate(events), "traces/test.jsonl", "2" * 64)
    return record, render_report(record), events


class Contents(unittest.TestCase):
    """Every element the brief lists for the final assessment, in both the record and the report."""

    def test_attack_report_has_every_required_element(self):
        record, text, _ = investigate([*ALL_FOUR, finish(
            source_citations=CITATION, severity="high", certainty="high", rests_on=["E1", "E3"],
            justification="E1 and E3 show a dos pattern that E2 confirms.")])
        for field in ("case_id", "decision", "suspected_class", "severity", "key_findings", "source_citations",
                      "alternative_explanations", "limitations", "response", "justification", "evidence"):
            self.assertIn(field, record)
        for needed in (f"# Incident report: {CASE}", "Attack (dos)", "Severity high", "## Key findings",
                       "[E1]", "[E2]", "[E3]", "**KB-P1** [E4]: stand-in", "A benign scan.", "Only one flow was seen.",
                       "contain and escalate", "Review the source host.", "Validation: passed, 12 of 12 checks",  # 13 with replay
                       "## Decision justification", "Rests on: E1 (inspect_traffic), E3 (explain_prediction), "
                       "E2 (run_detector)"):
            self.assertIn(needed, text)

    def test_statements_come_from_the_results(self):
        record, _, events = investigate([*ALL_FOUR, finish()])
        observed = next(f for f in record["key_findings"] if f["kind"] == "observed")
        self.assertEqual(observed["statement"], "src_pkts = 2 (benign reference: 2 to 800; unusual).")
        self.assertEqual(observed["agent_note"], "Scripted observation.")
        model = next(f for f in record["key_findings"] if f["kind"] == "model")
        self.assertIn("supporting conn_state = REJ (+1.2)", model["statement"])
        recorded = [e["result_sha256"] for e in events if e["event"] == "tool_call"]
        self.assertEqual([e["result_sha256"] for e in record["evidence"]], recorded)

    def test_detector_score_is_labelled_as_not_the_certainty(self):
        record, text, _ = investigate([*ALL_FOUR, finish()])
        self.assertEqual(record["certainty"], "medium")
        self.assertIn("score 0.99 (classifier output, not the certainty of this assessment)", text)

    def test_harness_written_assessment_says_so(self):
        record, text, _ = investigate([*ALL_FOUR, "not json"], Limits(max_rejected_replies=1))
        self.assertEqual((record["written_by"], record["decision"], record["response"]["tier"]),
                         ("harness", "insufficient_evidence", "human_review"))
        self.assertIn("This assessment was written by the harness", text)
        self.assertEqual(record["justification"]["evidence_ids"], [])  # it lists results it did not interpret

    def test_record_is_plain_json(self):
        record, _, _ = investigate([*ALL_FOUR, finish()])
        self.assertEqual(json.loads(json.dumps(record)), record)


class Proportionality(unittest.TestCase):
    def test_tier_follows_decision_certainty_and_severity(self):
        cases = {("benign", "none", "high"): "no_action", ("insufficient_evidence", "undetermined", "low"):
                 "human_review", ("attack", "high", "medium"): "review_then_contain",
                 ("attack", "low", "high"): "monitor", ("attack", "medium", "high"): "contain",
                 ("attack", "high", "high"): "contain_and_escalate"}
        for args, tier in cases.items():
            self.assertEqual(response_tier(*args), tier, args)

    def test_containment_beyond_the_tier_is_flagged(self):
        self.assertEqual(beyond_tier("human_review", "Block the source IP and rate limiting at the edge."),
                         ["block", "rate limiting"])
        self.assertEqual(beyond_tier("contain", "Block the source IP."), [])
        self.assertEqual(beyond_tier("no_action", "Keep routine monitoring."), [])
        record, text, _ = investigate([*ALL_FOUR, finish("insufficient_evidence", certainty="low",
                                                          recommended_response="Quarantine the host now.")])
        self.assertEqual(record["for_review"]["steps_beyond_policy"], ["quarantine"])
        self.assertIn("The policy governs.", text)

    def test_undecided_case_cannot_have_a_severity(self):
        record, _, events = investigate([*ALL_FOUR, finish("insufficient_evidence", severity="medium"),
                                         finish("insufficient_evidence")])
        self.assertEqual(sum(e["event"] == "reply_rejected" for e in events), 1)
        self.assertEqual(record["severity"], "undetermined")


class LinkedJustification(unittest.TestCase):
    def test_unknown_evidence_id_in_the_text_is_refused(self):
        _, _, events = investigate([*ALL_FOUR, finish(justification="E9 shows the attack beyond doubt."),
                                    finish()])
        reasons = [e["reason"] for e in events if e["event"] == "reply_rejected"]
        self.assertEqual(len(reasons), 1)
        self.assertIn("names E9, which is not a result", reasons[0])


if __name__ == "__main__":
    unittest.main()
