"""Harness tests (Part 2.1). No real LLM, detector or dataset is used here.

The stand-in tools return invented values and the stand-in LLM follows a script,
so these tests show how the harness behaves, not how well an agent investigates.

Usage: python -m unittest discover -s tests -v
"""
import json
import re
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent.harness import Harness, Limits, LLMReply, action_schema, citable  # noqa: E402
from agent.prompts import system_prompt  # noqa: E402
from agent.schemas import ASSESSMENTS, TOOL_SPECS, FinalAssessment  # noqa: E402

CASE = "FLOW-00001"


def stand_in_tools(predicted="dos", top=0.99, unusual=3, **overrides):
    rest = (1 - top) / 3
    tools = {
        "inspect_traffic": lambda case_id, focus: {
            "record_ids": [case_id], "focus": focus, "unusual_count": unusual,
            "observations": [{"feature": "src_pkts", "value": 2, "benign_reference": "2 to 800", "unusual": unusual > 0}]},
        "run_detector": lambda case_id: {
            "predicted_class": predicted, "model_id": "stand-in",
            "class_scores": {c: top if c == predicted else rest for c in ("benign", "bruteforce", "dos", "web")}},
        "explain_prediction": lambda case_id, target_class, top_k: {
            "target_class": target_class or predicted, "method": "stand-in", "output_scale": "log-odds", "base_value": 0.0,
            "target_logit": 1.5, "other_features_total": 0.3,
            "contributions": [{"feature": "conn_state", "value": "REJ", "contribution": 1.2, "effect": "supports"}]},
        "retrieve_knowledge": lambda query, top_k: {
            "passages": [{"passage_id": "P1", "text": "stand-in text", "source_title": "stand-in", "source_reference": "none", "relevance": 1.0}]},
    }
    return {**tools, **overrides}


def call(tool, **arguments):
    if tool != "retrieve_knowledge":
        arguments.setdefault("case_id", CASE)
    return {"reason": "scripted step", "action": tool, "arguments": arguments}


AUTO = "auto"  # filled in by ScriptedLLM from the results the conversation holds


def finish(decision="attack", **changes):
    attack = decision == "attack"
    body = {
        "case_id": CASE, "observed_behaviour": AUTO, "model_evidence": AUTO, "source_citations": [], "rests_on": AUTO,
        "justification": "Scripted justification for a harness test.", "decision": decision,
        "suspected_class": "dos" if attack else None,
        "severity": {"attack": "medium", "benign": "none"}.get(decision, "undetermined"), "certainty": "medium",
        "alternative_explanations": ["A benign scan."], "limitations": ["Only one flow was seen."],
        "recommended_response": "Review the source host.", **changes}
    return {"reason": "scripted finish", "action": "finish", "arguments": body}


def with_references(item, messages):
    """Point the scripted finish at the first inspect_traffic and explain_prediction results, if any."""
    if not isinstance(item, dict) or item.get("action") != "finish":
        return item
    found = {}
    for message in messages:
        hit = re.match(r"RESULT (E\d+) from (\w+)", message["content"])
        if hit:
            found.setdefault(hit[2], hit[1])
    body = dict(item["arguments"])
    if body.get("observed_behaviour") == AUTO:
        body["observed_behaviour"] = [{"evidence_id": found["inspect_traffic"], "feature": "src_pkts",
                                       "meaning": "Scripted observation."}] if "inspect_traffic" in found else []
    if body.get("model_evidence") == AUTO:
        body["model_evidence"] = {"evidence_id": found["explain_prediction"], "supporting": ["conn_state"],
                                  "opposing": [], "meaning": "Scripted model evidence."} \
            if "explain_prediction" in found else None
    if body.get("rests_on") == AUTO:
        body["rests_on"] = list(dict.fromkeys(found.values()))[:4]
    return {**item, "arguments": body}


ALL_FOUR = [call("inspect_traffic"), call("run_detector"), call("explain_prediction"),
            call("retrieve_knowledge", query="syn flood")]


class ScriptedLLM:
    """Replays a list; an item may also be a function of the last message, a raw string or an exception."""

    def __init__(self, script, tokens=(100, 50), delay=0.0):
        self.script, self.tokens, self.delay, self.seen, self.offered = list(script), tokens, delay, [], []

    def complete(self, messages, schema, max_tokens, timeout_s):
        self.seen.append(messages[-1]["content"])
        self.offered.append(json.dumps(schema))
        time.sleep(self.delay)
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if callable(item):
            item = item(messages[-1]["content"])
        item = with_references(item, messages)
        if isinstance(item, Exception):
            raise item
        return LLMReply(item if isinstance(item, str) else json.dumps(item), *self.tokens)


def run(script, tools=None, limits=Limits(), **llm_options):
    llm = ScriptedLLM(script, **llm_options)
    return Harness(llm, tools or stand_in_tools(), lambda c: c == CASE, limits).investigate(CASE), llm


class NormalOperation(unittest.TestCase):
    def test_completes_in_any_tool_order(self):
        for script in (ALL_FOUR, ALL_FOUR[::-1]):
            result, _ = run([*script, finish()])
            self.assertEqual((result.status, result.assessment_source), ("completed", "agent"))
            self.assertEqual([s.tool for s in result.state.steps], [a["action"] for a in script])
            self.assertEqual([s.evidence_id for s in result.state.steps], ["E1", "E2", "E3", "E4"])
            self.assertEqual(len({s.call_id for s in result.state.steps}), 4)

    def test_cannot_finish_before_required_tools(self):
        result, llm = run([ALL_FOUR[1], finish("insufficient_evidence"), ALL_FOUR[0], *ALL_FOUR[2:], finish()])
        self.assertEqual(result.status, "completed")
        self.assertIn("required tools without a result", llm.seen[2])

    def test_prompt_prefix_is_constant_and_lists_every_tool(self):
        self.assertEqual(system_prompt(), system_prompt())
        for name in TOOL_SPECS:
            self.assertIn(name, system_prompt())


class ConflictingEvidence(unittest.TestCase):
    """The detector says attack, yet nothing is unusual for benign traffic."""

    def test_conflict_leads_to_an_additional_call(self):
        react = lambda seen: (call("inspect_traffic", focus="connection") if "unsettled evidence" in seen
                              else self.fail("conflict was not reported"))
        result, llm = run([*ALL_FOUR, finish(), react, finish()], stand_in_tools(unusual=0))
        self.assertIn("NOTE (conflict)", llm.seen[2])
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.state.steps), 5)
        self.assertEqual(result.state.steps[4].arguments["focus"], "connection")

    def test_conflict_can_end_as_insufficient_evidence(self):
        result, _ = run([*ALL_FOUR, finish(), finish("insufficient_evidence")], stand_in_tools(unusual=0))
        self.assertEqual((result.status, result.assessment.decision), ("completed", "insufficient_evidence"))
        self.assertEqual(len(result.state.steps), 4)

    def test_low_score_and_unusual_benign_are_raised(self):
        result, _ = run([*ALL_FOUR, finish("insufficient_evidence")], stand_in_tools("benign", top=0.6, unusual=4))
        self.assertEqual(sorted(i.kind for i in result.state.issues), ["conflict", "weak_evidence"])

    def test_a_follow_up_made_before_the_issue_does_not_settle_it(self):
        script = [ALL_FOUR[0], call("inspect_traffic", focus="timing"), *ALL_FOUR[1:], finish(), finish("insufficient_evidence")]
        result, _ = run(script, stand_in_tools(unusual=0))
        self.assertEqual(len(result.state.rejections), 1)

    def test_consistent_evidence_raises_nothing(self):
        result, _ = run([*ALL_FOUR, finish()])
        self.assertEqual(result.state.issues, [])


class ToolFailures(unittest.TestCase):
    @staticmethod
    def broken(*_, **__):
        raise OSError("disk error")

    def test_retry_can_recover_and_the_failure_is_kept(self):
        attempts = []

        def flaky(case_id):
            attempts.append(1)
            return self.broken() if len(attempts) == 1 else stand_in_tools()["run_detector"](case_id)
        result, _ = run([ALL_FOUR[1], ALL_FOUR[1], ALL_FOUR[0], *ALL_FOUR[2:], finish()], stand_in_tools(run_detector=flaky))
        self.assertEqual(result.status, "completed")
        self.assertEqual([s.status for s in result.state.steps][:2], ["failed", "ok"])
        self.assertIsNone(result.state.steps[0].evidence_id)

    def test_permanent_failure_makes_the_investigation_incomplete(self):
        script = [*ALL_FOUR[:3], ALL_FOUR[3], ALL_FOUR[3], finish()]
        result, llm = run(script, stand_in_tools(retrieve_knowledge=self.broken))
        self.assertEqual((result.status, result.assessment_source), ("incomplete", "agent"))
        self.assertIn("retrieve_knowledge", result.stop_reason)
        self.assertIn("now unavailable", llm.seen[-1])

    def test_timeout_and_malformed_result_count_as_failures(self):
        slow = lambda query, top_k: time.sleep(1)
        wrong = lambda case_id: {"predicted_class": "probe"}
        result, _ = run([ALL_FOUR[3], ALL_FOUR[1], "not json"], stand_in_tools(retrieve_knowledge=slow, run_detector=wrong),
                        Limits(tool_timeout_s=0.05))
        self.assertIn("TimeoutError", result.state.steps[0].error)
        self.assertIn("invalid result", result.state.steps[1].error)

    def test_llm_failure_is_retried_once(self):
        result, _ = run([ConnectionError("down"), *ALL_FOUR, finish()])
        self.assertEqual(result.status, "completed")
        result, _ = run([ConnectionError("down")])
        self.assertEqual((result.status, result.assessment_source), ("incomplete", "harness"))


class InvalidInputs(unittest.TestCase):
    def test_unknown_case_is_refused_before_any_llm_call(self):
        llm = ScriptedLLM([finish()])
        with self.assertRaises(ValueError):
            Harness(llm, stand_in_tools(), lambda c: False).investigate("FLOW-99999")
        self.assertEqual(llm.seen, [])

    def test_bad_replies_never_execute_a_tool(self):
        bad = ["not json", call("delete_logs"), call("inspect_traffic", focus="everything"), call("run_detector", case_id="FLOW-00002")]
        result, _ = run(bad)
        self.assertEqual(result.state.steps, [])
        self.assertEqual(len(result.state.rejections), 4)
        self.assertEqual(result.stop_reason, "too many rejected replies")

    def test_repeated_call_is_refused(self):
        result, llm = run([ALL_FOUR[0], ALL_FOUR[0], *ALL_FOUR[1:], finish()])
        self.assertIn("already succeeded; its result is E1", llm.seen[2])
        self.assertEqual(len(result.state.steps), 4)

    def test_contradictory_assessment_is_refused(self):
        for bad in (finish("benign", suspected_class="dos"), finish(suspected_class=None), finish(observed_behaviour=[]),
                    finish(certainty="low"), finish(source_citations=[{"passage_id": "E2", "evidence_id": "E2",
                                                                       "how_it_relates": "Scripted link to the flow."}])):
            result, _ = run([*ALL_FOUR, bad, finish()])
            self.assertEqual(len(result.state.rejections), 1)

    def test_references_must_match_the_results(self):
        """Stand-in results: E1 shows src_pkts only; E3 has conn_state with a positive contribution."""
        model = {"evidence_id": "E3", "supporting": ["conn_state"], "opposing": [], "meaning": "Scripted model evidence."}
        for bad, reason in (
                ({"observed_behaviour": [{"evidence_id": "E1", "feature": "duration", "meaning": "Scripted observation."}]},
                 "duration is not shown in E1"),
                ({"observed_behaviour": [{"evidence_id": "E2", "feature": "src_pkts", "meaning": "Scripted observation."}]},
                 "E2 is not a result of inspect_traffic"),
                ({"model_evidence": {**model, "supporting": [], "opposing": ["conn_state"]}},
                 "conn_state does not oppose dos"),
                ({"model_evidence": None}, "model_evidence is missing"),
                ({"source_citations": [{"passage_id": "P1", "evidence_id": "E4", "how_it_relates": "https://example.org/p1"}]},
                 "should match pattern"),
                ({"source_citations": [{"passage_id": "P1", "evidence_id": "E4", "how_it_relates": "rfc-editor.org"}]},
                 "say in words"),
                # llama.cpp does not escape inside a pattern, so a quote could end the JSON string early
                ({"source_citations": [{"passage_id": "P1", "evidence_id": "E4", "how_it_relates": 'Matches the "flood" case.'}]},
                 "should match pattern")):
            result, llm = run([*ALL_FOUR, finish(**bad), finish()])
            self.assertEqual(len(result.state.rejections), 1, reason)
            self.assertIn(reason, result.state.rejections[0])


class ExhaustedBudgets(unittest.TestCase):
    def assert_stopped_safely(self, result, reason):
        self.assertEqual((result.status, result.assessment_source), ("incomplete", "harness"))
        self.assertEqual(result.assessment.decision, "insufficient_evidence")
        self.assertIn(reason, result.stop_reason)
        assessment = result.assessment
        self.assertEqual((assessment.observed_behaviour, assessment.model_evidence, assessment.source_citations),
                         ([], None, []))  # the harness interprets nothing

    def test_tool_limit_allows_one_final_conclusion(self):
        result, llm = run([*ALL_FOUR, finish()], limits=Limits(max_tool_calls=4))
        self.assertEqual(result.status, "completed")
        self.assertIn("No more tool calls", llm.seen[-1])

    def test_tool_limit_with_open_conflict_only_permits_insufficient_evidence(self):
        result, _ = run([*ALL_FOUR, finish(), finish("insufficient_evidence")], stand_in_tools(unusual=0), Limits(max_tool_calls=4))
        self.assertEqual(result.assessment.decision, "insufficient_evidence")
        self.assertEqual(len(result.state.steps), 4)

    def test_tool_calls_are_impossible_after_the_limit(self):
        result, _ = run([ALL_FOUR[0], ALL_FOUR[1]], limits=Limits(max_tool_calls=1))
        self.assertEqual(len(result.state.steps), 1)
        self.assert_stopped_safely(result, "rejected")

    def test_token_limit(self):
        result, _ = run([*ALL_FOUR, "not json"], limits=Limits(max_total_tokens=12_000), tokens=(3_000, 200))
        self.assert_stopped_safely(result, "token limit")
        self.assertLessEqual(result.state.total_tokens, 12_000)

    def test_time_limit(self):
        result, _ = run([*ALL_FOUR, finish()], limits=Limits(max_seconds=0.1), delay=0.12)
        self.assert_stopped_safely(result, "time limit")

    def test_llm_call_limit(self):
        result, _ = run(["not json"], limits=Limits(max_llm_calls=3, max_rejected_replies=9))
        self.assert_stopped_safely(result, "LLM call limit")
        self.assertEqual(result.state.llm_calls, 3)


class OfferedReplies(unittest.TestCase):
    """The reply grammar leaves out what the harness would refuse anyway."""

    def test_finish_is_offered_only_when_every_tool_has_a_result(self):
        _, llm = run([*ALL_FOUR, finish()])
        self.assertEqual(["BenignAssessment" in o for o in llm.offered], [False] * 4 + [True])

    def test_open_conflict_offers_tools_or_insufficient_evidence(self):
        _, llm = run([*ALL_FOUR, finish("insufficient_evidence")], stand_in_tools(unusual=0))
        self.assertNotIn("AttackAssessment", llm.offered[-1])
        self.assertIn("InsufficientEvidenceAssessment", llm.offered[-1])
        self.assertIn("inspect_traffic", llm.offered[-1])

    def test_last_calls_are_reserved_for_the_required_tools(self):
        script = [call("inspect_traffic", focus=f) for f in ("overview", "volume")] + ALL_FOUR[1:] + [finish()]
        result, llm = run(script, limits=Limits(max_tool_calls=5))
        self.assertIn("inspect_traffic", llm.offered[1])
        self.assertNotIn("inspect_traffic", llm.offered[2])
        self.assertEqual(result.status, "completed")

    def test_used_focus_and_detector_are_not_offered_again(self):
        _, llm = run([*ALL_FOUR, finish()])
        self.assertIn("overview", llm.offered[0])
        self.assertNotIn("\"overview\"", llm.offered[1])
        self.assertIn("run_detector", llm.offered[1])
        self.assertNotIn("run_detector", llm.offered[2])

    def test_only_returned_evidence_features_and_passages_can_be_cited(self):
        result, _ = run([*ALL_FOUR, finish()])
        offered = citable(result.state, tuple(ASSESSMENTS))["attack"]
        model = {"evidence_id": "E3", "supporting": ["conn_state"], "opposing": [], "meaning": "Scripted model evidence."}
        good = finish(observed_behaviour=[{"evidence_id": "E1", "feature": "src_pkts", "meaning": "Scripted observation."}],
                      model_evidence=model, rests_on=["E1", "E2"],
                      source_citations=[{"passage_id": "P1", "evidence_id": "E4", "how_it_relates": "Scripted link to the flow."}])["arguments"]
        offered.model_validate(good)
        for bad in ({"rests_on": ["E9"]}, {"rests_on": []},  # unknown evidence; an attack must rest on some
                    {"observed_behaviour": [{"evidence_id": "E9", "feature": "src_pkts", "meaning": "Scripted observation."}]},
                    {"observed_behaviour": [{"evidence_id": "E1", "feature": "duration", "meaning": "Scripted observation."}]},
                    {"model_evidence": {**model, "supporting": [], "opposing": ["conn_state"]}},  # wrong sign
                    {"model_evidence": None},  # the prediction was explained, so it must be described
                    {"source_citations": [{"passage_id": "T1046-P1", "evidence_id": "E4", "how_it_relates": "Scripted link to the flow."}]},
                    {"source_citations": [{"passage_id": "P1", "evidence_id": "E1", "how_it_relates": "Scripted link to the flow."}]}):
            with self.assertRaises(ValueError):
                offered.model_validate({**good, **bad})

    def test_nothing_observed_allows_only_insufficient_evidence(self):
        broken = stand_in_tools(inspect_traffic=lambda **_: (_ for _ in ()).throw(TimeoutError("slow")))
        result, llm = run([ALL_FOUR[0], ALL_FOUR[0], *ALL_FOUR[1:], finish("insufficient_evidence")], broken)
        self.assertNotIn("BenignAssessment", llm.offered[-1])
        self.assertIn("InsufficientEvidenceAssessment", llm.offered[-1])
        self.assertEqual(result.assessment.decision, "insufficient_evidence")


class LeanConfiguration(unittest.TestCase):
    """Part 4.2: the lean limits change only what the reply grammar allows, not the prompt or the evidence rules."""
    LEAN = Limits(max_reason_chars=100, max_passages=2)

    def test_lean_limits_shape_the_offered_replies(self):
        for limits, reason, passages in ((Limits(), 200, 3), (self.LEAN, 100, 2)):
            result, llm = run([*ALL_FOUR, finish()], limits=limits)
            self.assertEqual(result.status, "completed")
            first = json.loads(llm.offered[0])
            text = json.dumps(first)
            self.assertIn(f'"maxLength": {reason}, "minLength": 3', text)
            top_k = re.search(r'"query": \{[^}]*\}, "top_k": \{[^}]*"maximum": (\d+)', text)  # the search's top_k
            self.assertEqual(int(top_k[1]), passages)

    def test_same_prompt_and_evidence_rules(self):
        base, _ = run([*ALL_FOUR, finish()])
        lean, _ = run([*ALL_FOUR, finish()], limits=self.LEAN)
        self.assertEqual(base.state.messages[:2], lean.state.messages[:2])
        self.assertEqual((base.status, base.state.missing_tools()), (lean.status, lean.state.missing_tools()))

    def test_lean_refuses_a_longer_reason_in_its_grammar_only(self):
        """The grammar stops a longer reason from being written; a reply parsed afterwards is still accepted."""
        long_reason = {**ALL_FOUR[0], "reason": "x" * 150}
        result, _ = run([long_reason, *ALL_FOUR[1:], finish()], limits=self.LEAN)
        self.assertEqual(result.status, "completed")


class Schemas(unittest.TestCase):
    def test_usable_tools_decide_what_the_llm_may_reply(self):
        everything, finish_only = (
            json.dumps(action_schema(t).json_schema()) for t in ({n: s.input_model for n, s in TOOL_SPECS.items()}, {}))
        self.assertIn('"const": "inspect_traffic"', everything)
        self.assertNotIn('"const": "inspect_traffic"', finish_only)

    def test_assessment_has_every_field_the_brief_asks_for(self):
        """The brief's key findings are observed_behaviour and model_evidence (Part 3.2)."""
        needed = {"case_id", "decision", "suspected_class", "severity", "observed_behaviour", "model_evidence",
                  "source_citations", "alternative_explanations", "limitations", "recommended_response",
                  "justification", "certainty"}
        self.assertLessEqual(needed, set(FinalAssessment.model_fields))

    def test_evidence_and_reasoning_are_written_before_the_decision(self):
        result, _ = run([*ALL_FOUR, finish()])
        for model in [*ASSESSMENTS.values(), *citable(result.state, tuple(ASSESSMENTS)).values()]:
            order = list(model.model_json_schema()["properties"])
            self.assertEqual(order[:7], ["case_id", "observed_behaviour", "model_evidence", "source_citations", "rests_on",
                                         "justification", "decision"])

    def test_longest_valid_finish_fits_in_one_reply(self):
        """Every text and list at its maximum. At 2 characters per token (below what the local models
        use for English JSON) the reply still fits, so a long assessment cannot be cut off."""
        text = lambda n: "x" * n
        biggest = {
            "case_id": CASE,
            "observed_behaviour": [{"evidence_id": "E10", "feature": text(40), "meaning": text(150)}] * 3,
            "model_evidence": {"evidence_id": "E10", "supporting": [text(40)] * 3, "opposing": [text(40)] * 2,
                               "meaning": text(150)},
            "source_citations": [{"passage_id": "RFC9293-SEC3-P10", "evidence_id": "E10", "how_it_relates": ("x" * 9 + " ") * 20}] * 2,
            "rests_on": ["E10"] * 4, "justification": text(400), "recommended_response": text(200),
            "alternative_explanations": [text(200)] * 2, "limitations": [text(200)] * 2,
            "decision": "insufficient_evidence", "suspected_class": "bruteforce", "severity": "undetermined",
            "certainty": "medium"}
        ASSESSMENTS["insufficient_evidence"].model_validate(biggest)
        for field, value in [("justification", text(401)), ("limitations", [text(200)] * 3),
                             ("observed_behaviour", biggest["observed_behaviour"] * 2)]:
            with self.assertRaises(ValueError):
                ASSESSMENTS["insufficient_evidence"].model_validate({**biggest, field: value})
        reply = json.dumps({"reason": text(200), "action": "finish", "arguments": biggest}, separators=(",", ":"))
        self.assertLessEqual(len(reply) / 2, Limits().max_reply_tokens)

    def test_missing_tool_is_refused_at_start_up(self):
        tools = stand_in_tools()
        del tools["run_detector"]
        with self.assertRaises(ValueError):
            Harness(ScriptedLLM([finish()]), tools, lambda c: True)


if __name__ == "__main__":
    unittest.main()
