"""Execution trace and validator tests (Part 3.1). Scripted LLM and stand-in tools, as in test_harness.

Usage: python -m unittest discover -s tests -v
"""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent.harness import Harness, Limits  # noqa: E402
from agent.trace import TraceRecorder, read_trace  # noqa: E402
from agent.validate import validate  # noqa: E402
from test_harness import ALL_FOUR, CASE, ScriptedLLM, call, finish, stand_in_tools  # noqa: E402

PASSAGE = {"passage_id": "KB-P1", "text": "stand-in text", "source_title": "stand-in", "source_reference": "none",
           "relevance": 1.0}


def tools(**overrides):
    return stand_in_tools(retrieve_knowledge=lambda query, top_k: {"passages": [PASSAGE]}, **overrides)


def traced(script, tool_set=None, limits=Limits(), watch=None):
    """Run a scripted investigation with a recorder; return the investigation and its trace events."""
    with tempfile.TemporaryDirectory() as folder:
        recorder = TraceRecorder(folder)
        if watch:
            script = [watch(recorder) if item == "watch" else item for item in script]
        with recorder:
            result = Harness(ScriptedLLM(script), tool_set or tools(), lambda c: c == CASE, limits,
                             recorder=recorder, environment={"note": "test"}).investigate(CASE)
        return result, read_trace(recorder.path)


def failed(report):
    return {c["check"] for c in report["checks"] if not c["passed"]}


LINK = "The stand-in passage describes this behaviour."
CITED = finish(source_citations=[{"passage_id": "KB-P1", "evidence_id": "E4", "how_it_relates": LINK}])


class Recording(unittest.TestCase):
    def test_every_call_is_recorded_with_the_required_fields(self):
        result, events = traced([*ALL_FOUR, CITED])
        kinds = [e["event"] for e in events]
        self.assertEqual((kinds[0], kinds[-1]), ("investigation_started", "investigation_finished"))
        calls = [e for e in events if e["event"] == "tool_call"]
        self.assertEqual([c["tool"] for c in calls], [a["action"] for a in ALL_FOUR])
        for c in calls:
            self.assertEqual(c["investigation_id"], result.state.investigation_id)
            for key in ("call_id", "tool", "arguments", "started", "status", "duration_s", "result", "evidence_id"):
                self.assertIsNotNone(c[key], key)
            self.assertIs(c["cached"], False)
        self.assertEqual([c["evidence_id"] for c in calls], ["E1", "E2", "E3", "E4"])
        self.assertEqual(kinds.count("llm_call"), 5)

    def test_events_are_written_while_the_investigation_runs(self):
        lines_seen = []

        def watch(recorder):
            def reply(_):
                lines_seen.append(len(read_trace(recorder.path)))
                return ALL_FOUR[2]
            return reply

        traced([ALL_FOUR[0], ALL_FOUR[1], "watch", ALL_FOUR[3], CITED], watch=watch)
        # By the third request the start, two LLM calls, two tool calls and their messages are on disk.
        self.assertGreaterEqual(lines_seen[0], 7)

    def test_finish_citing_a_missing_result_is_refused_and_recorded(self):
        made_up = finish(observed_behaviour=[{"evidence_id": "E9", "feature": "src_pkts", "meaning": "Scripted observation."}])
        wrong_passage = finish(source_citations=[{"passage_id": "KB-P2", "evidence_id": "E4", "how_it_relates": LINK}])
        result, events = traced([*ALL_FOUR, made_up, wrong_passage, CITED])
        reasons = [e["reason"] for e in events if e["event"] == "reply_rejected"]
        self.assertIn("E9", reasons[0])
        self.assertIn("KB-P2", reasons[1])
        self.assertEqual(result.status, "completed")

    def test_failed_calls_and_rejections_are_kept(self):
        flaky = iter([RuntimeError("disk busy")])

        def detector(case_id):
            error = next(flaky, None)
            if error:
                raise error
            return stand_in_tools()["run_detector"](case_id)

        script = [ALL_FOUR[0], ALL_FOUR[1], ALL_FOUR[1], call("run_detector"), *ALL_FOUR[2:], CITED]
        _, events = traced(script, tools(run_detector=detector))
        calls = [e for e in events if e["event"] == "tool_call"]
        first_detector = next(c for c in calls if c["tool"] == "run_detector")
        self.assertEqual((first_detector["status"], first_detector["evidence_id"]), ("failed", None))
        self.assertIn("disk busy", first_detector["error"])
        self.assertIn("reply_rejected", [e["event"] for e in events])  # the repeat after the retry succeeded
        self.assertTrue(validate(events)["passed"])


class Validation(unittest.TestCase):
    def setUp(self):
        _, self.events = traced([*ALL_FOUR, CITED])

    def test_a_complete_investigation_passes(self):
        report = validate(self.events, replay=tools())
        self.assertTrue(report["passed"], failed(report))
        self.assertEqual(len(report["checks"]), 13)

    def test_incomplete_investigation_is_traceable_but_fails_completion(self):
        broken = tools(explain_prediction=lambda **_: (_ for _ in ()).throw(TimeoutError("slow")))
        cited = finish(source_citations=[{"passage_id": "KB-P1", "evidence_id": "E3", "how_it_relates": LINK}])  # search is E3
        script = [*ALL_FOUR[:2], ALL_FOUR[2], ALL_FOUR[2], ALL_FOUR[3], cited]
        result, events = traced(script, broken)
        report = validate(events)
        self.assertEqual(result.status, "incomplete")
        self.assertEqual(failed(report), {"Required tools completed"})
        self.assertTrue(report["traceable"])

    def test_tampering_is_detected(self):
        def changed(edit):
            events = copy.deepcopy(self.events)
            edit(events)
            return failed(validate(events))

        tool_calls = [i for i, e in enumerate(self.events) if e["event"] == "tool_call"]
        finish_event = len(self.events) - 1
        cases = {
            "Results preserved": lambda ev: ev[tool_calls[1]]["result"].update(predicted_class="benign"),
            "Cited evidence resolves": lambda ev: ev[finish_event]["assessment"]["observed_behaviour"][0].update(
                evidence_id="E9"),
            "Grounding matches results": lambda ev: ev[finish_event]["grounding"]["observed_behaviour"][0].update(
                value=999),
            "Cited passages resolve": lambda ev: ev[finish_event]["assessment"]["source_citations"][0].update(
                evidence_id="E1"),
            "Cached results marked": lambda ev: ev[tool_calls[0]].update(cached=True),
            "Evidence IDs": lambda ev: ev[tool_calls[2]].update(evidence_id="E7"),
            "Totals consistent": lambda ev: ev[finish_event]["totals"].update(tool_calls=3),
            "Status consistent": lambda ev: ev[finish_event].update(assessment_source="harness"),
            "Trace structure": lambda ev: ev.reverse(),
        }
        for check, edit in cases.items():
            self.assertIn(check, changed(edit), check)
        self.assertIn("Required tools completed", changed(lambda ev: ev.pop(tool_calls[3])))

    def test_replay_detects_a_tool_that_no_longer_gives_the_same_result(self):
        moved = tools(run_detector=lambda case_id: {**stand_in_tools()["run_detector"](case_id), "model_id": "v2"})
        self.assertEqual(failed(validate(self.events, replay=moved)), {"Tool results reproduce"})

    def test_trace_is_plain_json_lines(self):
        for event in self.events:
            json.dumps(event)


if __name__ == "__main__":
    unittest.main()
