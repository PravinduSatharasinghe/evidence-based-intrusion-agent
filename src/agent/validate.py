"""Check an execution trace on its own, without trusting the harness that wrote it.

Structural checks only: they show that the claimed calls happened, that results are preserved,
and that every cited evidence ID points to a real result. Whether a statement is supported by
that result is a separate, manual review (Part 4).
"""
from pydantic import ValidationError

from .grounding import ground, reference_problems
from .harness import result_hash
from .schemas import ASSESSMENTS, TOOL_SPECS

FIELDS = {
    "investigation_started": {"case_id", "limits", "required_tools", "environment", "system_prompt"},
    "llm_call": {"llm_call_id", "started", "attempt", "status", "duration_s", "offered"},
    "tool_call": {"call_id", "llm_call_id", "tool", "arguments", "reason", "started", "duration_s", "status",
                  "evidence_id", "result", "result_sha256", "error", "cached", "origin"},
    "reply_rejected": {"llm_call_id", "reason"},
    "evidence_note": {"after_call_id", "kind", "text"},
    "harness_note": {"text"},
    "message_to_agent": {"text"},
    "investigation_finished": {"case_id", "status", "stop_reason", "assessment_source", "assessment", "grounding",
                               "totals"},
}


def validate(events, replay=None):
    """Return a report with one entry per check. `replay`, if given, maps tool names to functions:
    every successful call is then run again with its recorded arguments and must give the same result."""
    checks = []

    def check(name, problems, passed_detail):
        checks.append({"check": name, "passed": not problems, "detail": problems or passed_detail})

    # 1. Structure
    problems = []
    kinds = [e.get("event") for e in events]
    if not events or kinds[0] != "investigation_started" or kinds[-1] != "investigation_finished":
        problems.append("the trace must start with investigation_started and end with investigation_finished")
    if kinds.count("investigation_started") != 1 or kinds.count("investigation_finished") != 1:
        problems.append("expected exactly one start and one finish event")
    if len({e.get("investigation_id") for e in events}) != 1:
        problems.append("events from more than one investigation")
    for i, e in enumerate(events, 1):
        missing = FIELDS.get(e.get("event"), {"<unknown event>"}) - set(e)
        if missing or "time" not in e:
            problems.append(f"line {i} ({e.get('event')}): missing {sorted(missing | ({'time'} - set(e)))}")
    times = [e.get("time", "") for e in events]
    if times != sorted(times):
        problems.append("timestamps are not in order")
    check("Trace structure", problems, f"{len(events)} events from one investigation, in time order")
    if problems and (not events or kinds[0] != "investigation_started" or kinds[-1] != "investigation_finished"):
        return report(events, checks)

    start, finish = events[0], events[-1]
    llm_calls = [e for e in events if e["event"] == "llm_call"]
    calls = [e for e in events if e["event"] == "tool_call"]
    ok = [c for c in calls if c["status"] == "ok"]
    by_evidence = {c["evidence_id"]: c for c in ok}

    # 2. Unique IDs and links
    problems = []
    call_ids, llm_ids = [c["call_id"] for c in calls], [c["llm_call_id"] for c in llm_calls]
    if len(set(call_ids)) != len(call_ids):
        problems.append("duplicate tool call IDs")
    if len(set(llm_ids)) != len(llm_ids):
        problems.append("duplicate LLM call IDs")
    problems += [f"{c['call_id']} names LLM call {c['llm_call_id']}, which is not in the trace"
                 for c in calls if c["llm_call_id"] not in llm_ids]
    check("Unique call IDs", problems, f"{len(calls)} tool calls and {len(llm_calls)} LLM calls, each with its own ID; "
                                       "every tool call links to the LLM reply that requested it")

    # 3. Evidence IDs
    problems = []
    expected = [f"E{i}" for i in range(1, len(ok) + 1)]
    if [c["evidence_id"] for c in ok] != expected:
        problems.append(f"successful calls must be numbered {expected}, got {[c['evidence_id'] for c in ok]}")
    problems += [f"failed call {c['call_id']} has evidence ID {c['evidence_id']}"
                 for c in calls if c["status"] != "ok" and c["evidence_id"] is not None]
    check("Evidence IDs", problems, ", ".join(f"{c['evidence_id']} = {c['tool']} ({c['call_id']})" for c in ok)
          or "no successful calls")

    # 4. Results preserved and intact
    problems = []
    for c in calls:
        if c["status"] == "ok":
            if c["result"] is None or c["result_sha256"] != result_hash(c["result"]):
                problems.append(f"{c['call_id']}: result missing or changed since it was recorded")
                continue
            try:
                TOOL_SPECS[c["tool"]].output_model.model_validate(c["result"])
            except (KeyError, ValidationError) as error:
                problems.append(f"{c['call_id']}: result does not fit the {c['tool']} output schema ({error})")
        elif not c["error"]:
            problems.append(f"failed call {c['call_id']} has no error message")
    check("Results preserved", problems, f"{len(ok)} results stored in full, hashes match, schemas valid; "
                                         f"{len(calls) - len(ok)} failed calls kept with their errors")

    # 5. Caching
    problems = [f"{c['call_id']}: cached result without an origin" for c in calls
                if c["cached"] is not False and (not c["origin"] or c["origin"] == "executed")]
    cached = [c for c in calls if c["cached"]]
    check("Cached results marked", problems,
          f"{len(cached)} cached, with origins {[c['origin'] for c in cached]}" if cached
          else "no cached results: every result came from running the tool in this investigation")

    # 6. Required tools
    required = start["required_tools"]
    missing = [t for t in required if not any(c["tool"] == t for c in ok)]
    check("Required tools completed", [f"no successful call to {t}" for t in missing],
          "; ".join(f"{t}: {', '.join(c['evidence_id'] for c in ok if c['tool'] == t)}" for t in required))

    # 7. Status agrees with the evidence
    problems = []
    if finish["status"] == "completed" and (missing or finish["assessment_source"] != "agent"):
        problems.append("marked completed, but required tools are missing or the harness wrote the assessment")
    if finish["status"] == "incomplete" and not missing and finish["assessment_source"] == "agent":
        problems.append("marked incomplete although every required tool succeeded and the agent finished")
    check("Status consistent", problems, f"{finish['status']} ({finish['stop_reason']}), "
                                         f"assessment written by the {finish['assessment_source']}")

    # 8. Assessment
    problems = []
    assessment = finish["assessment"]
    try:
        ASSESSMENTS[assessment["decision"]].model_validate(assessment)
    except (KeyError, ValidationError) as error:
        problems.append(f"assessment is not valid: {error}")
    if assessment.get("case_id") != start["case_id"]:
        problems.append(f"assessment is for {assessment.get('case_id')}, the trace for {start['case_id']}")
    check("Assessment valid", problems, f"{assessment.get('decision')} for {start['case_id']}")

    # 9 and 10. Every reference names a result of the right tool, and a feature or passage it contains
    results = {e: {"tool": c["tool"], "call_id": c["call_id"], "result": c["result"]} for e, c in by_evidence.items()}
    references = reference_problems(assessment, results, finish["assessment_source"] == "agent")
    observed, model = assessment.get("observed_behaviour", []), assessment.get("model_evidence")
    citations = assessment.get("source_citations", [])
    named = len(observed) + (len(model["supporting"]) + len(model["opposing"]) if model else 0)
    check("Cited evidence resolves", [p for p in references if not p.startswith("source_citations")],
          f"{len(observed)} observed values and {'1 explanation' if model else 'no explanation'} "
          f"({named} features in all) resolve to recorded results, with the right sign for each contribution")
    check("Cited passages resolve", [p for p in references if p.startswith("source_citations")],
          f"{len(citations)} of {len(citations)} passages were returned by the search they cite" if citations
          else "no passages cited")

    # 11. Totals agree with the events
    problems, totals = [], finish["totals"]
    counted = {"tool_calls": len(calls), "llm_calls": len(llm_calls),
               "prompt_tokens": sum(e.get("prompt_tokens", 0) for e in llm_calls),
               "completion_tokens": sum(e.get("completion_tokens", 0) for e in llm_calls),
               "rejected_replies": kinds.count("reply_rejected")}
    problems += [f"{k}: reported {totals.get(k)}, counted {v}" for k, v in counted.items() if totals.get(k) != v]
    check("Totals consistent", problems, ", ".join(f"{k} {v}" for k, v in counted.items()))

    # 12. The grounded justification in the trace is exactly what the recorded results give
    notes = [e["text"] for e in events if e["event"] == "evidence_note"]
    if references:
        problems = ["cannot be rebuilt, because some references do not resolve"]
    else:
        rebuilt = ground(assessment, results, notes, finish["assessment_source"] == "agent")
        problems = [] if rebuilt == finish.get("grounding") else [
            "the grounded justification differs from the one rebuilt from the recorded results"]
    check("Grounding matches results", problems, "the values, benign references, contributions and sources in "
                                                 "the grounded justification are exactly those in the recorded results")

    # 13. Optional: run every successful call again
    if replay is not None:
        problems = []
        for c in ok:
            try:
                again = TOOL_SPECS[c["tool"]].output_model.model_validate(replay[c["tool"]](**c["arguments"])).model_dump()
            except Exception as error:
                problems.append(f"{c['call_id']} {c['tool']}: failed on replay ({type(error).__name__}: {error})")
                continue
            if result_hash(again) != c["result_sha256"]:
                problems.append(f"{c['call_id']} {c['tool']}: replay gave a different result")
        check("Tool results reproduce", problems, f"{len(ok)} of {len(ok)} successful calls run again with the "
                                                  "recorded arguments give identical results")
    return report(events, checks, (finish.get("grounding") or {}).get("numbers_not_in_evidence", []))


def report(events, checks, numbers=()):
    """`numbers` are numbers the agent wrote that no result contains. They are listed for the factual review
    and do not fail the structural validation."""
    first = events[0] if events else {}
    required = next((c for c in checks if c["check"] == "Required tools completed"), None)
    return {"investigation_id": first.get("investigation_id"), "case_id": first.get("case_id"),
            "passed": all(c["passed"] for c in checks),
            "traceable": all(c["passed"] for c in checks if c["check"] != "Required tools completed"),
            "required_tools_completed": bool(required and required["passed"]),
            "checks": checks, "for_review": {"numbers_not_in_evidence": list(numbers)}}
