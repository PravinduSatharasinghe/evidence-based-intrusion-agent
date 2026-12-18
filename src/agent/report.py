"""The final assessment as a structured record and as a readable incident report (Part 3.3).

Both are built from the execution trace alone, so they can be regenerated and checked for any recorded
investigation. The agent's words (meanings, justification, alternatives, limitations, suggested steps) are kept
apart from statements that code writes from the tool results (values, benign references, contributions,
sources), and every finding carries the evidence ID of the result it comes from.
"""
from .policy import TIERS, beyond_tier, response_tier

FORMAT = "netlab-incident-assessment/1"
SCORE_NOTE = "classifier output, not the certainty of this assessment"
PASSAGE_NOTE = "A passage describes a mechanism in general; it does not by itself show that this flow is an attack."


def build_assessment(events, validation=None, trace_file=None, trace_sha256=None):
    """The structured final assessment. `validation` is a report from validate(); its checks are summarised."""
    start, finish = events[0], events[-1]
    a, g = finish["assessment"], finish["grounding"]
    tier = response_tier(a["decision"], a["severity"], a["certainty"])
    env = start["environment"]
    return {
        "format": FORMAT,
        "case_id": a["case_id"],
        "investigation_id": start["investigation_id"],
        "finished": finish["time"],
        "status": finish["status"],
        "stop_reason": finish["stop_reason"],
        "written_by": finish["assessment_source"],
        "decision": a["decision"],
        "suspected_class": a["suspected_class"],
        "severity": a["severity"],
        "certainty": a["certainty"],
        "detector": g["detector"] and {**g["detector"], "note": SCORE_NOTE},
        "justification": g["justification"],
        "key_findings": key_findings(g),
        "model_evidence": g["model_evidence"],
        "source_citations": g["security_interpretation"],
        "uncertainty": {"score_and_certainty": g["uncertainty"]["score_and_certainty"],
                        "conflicting_evidence": g["uncertainty"]["conflicting_evidence"]},
        "alternative_explanations": a["alternative_explanations"],
        "limitations": a["limitations"],
        "response": {"tier": tier, "policy": TIERS[tier], "agent_recommendation": a["recommended_response"]},
        "for_review": {"numbers_not_in_evidence": g["numbers_not_in_evidence"],
                       "steps_beyond_policy": beyond_tier(tier, a["recommended_response"])},
        "evidence": [evidence_entry(e) for e in events if e["event"] == "tool_call"],
        "provenance": {
            "trace_file": trace_file, "trace_sha256": trace_sha256,
            "model": f"{env['model']['name']}, {env['model']['quantisation']}, {env['model']['licence']}",
            "model_file_sha256": env["model"]["sha256"],
            "runtime": f"{env['runtime']['name']} {env['runtime']['version']}, "
                       f"{'CPU only' if env['generation']['device'] == 'none' else env['generation']['device']}",
            "code_sha256": env["code_sha256"], "cases": env["cases"], "totals": finish["totals"],
            "validation": validation and {
                "passed": validation["passed"], "required_tools_completed": validation["required_tools_completed"],
                "checks": len(validation["checks"]),
                "failed": [c["check"] for c in validation["checks"] if not c["passed"]],
                "replayed": any(c["check"] == "Tool results reproduce" for c in validation["checks"])}},
    }


def key_findings(g):
    """One finding per result the assessment rests on. `statement` is written by code from the result;
    `agent_note` is the agent's reading of it."""
    found = []
    d = g["detector"]
    if d:
        found.append({"kind": "detector", "evidence_id": d["evidence_id"], "agent_note": None,
                      "statement": f"The detector ({d['model_id']}) predicts {d['predicted_class']} with score "
                                   f"{d['top_score']} ({SCORE_NOTE})."})
    for o in g["observed_behaviour"]:
        compared = "not compared with benign traffic" if o["benign_reference"] == "not compared" else \
            f"benign reference: {o['benign_reference']}; {'unusual' if o['unusual'] else 'within it'}"
        found.append({"kind": "observed", "evidence_id": o["evidence_id"], "records": o["record_ids"],
                      "statement": f"{o['feature']} = {o['value']} ({compared}).", "agent_note": o["meaning"]})
    m = g["model_evidence"]
    if m:
        sides = [f"{side} {', '.join(f'{c['feature']} = {c['value']} ({c['contribution']:+})' for c in m[side])}"
                 for side in ("supporting", "opposing") if m[side]]
        found.append({"kind": "model", "evidence_id": m["evidence_id"], "agent_note": m["meaning"],
                      "statement": f"Explanation of class {m['explained_class']} on the {m['output_scale']}: "
                                   f"{'; '.join(sides) or 'no features named'}."})
    return found


def evidence_entry(call):
    entry = {k: call[k] for k in ("call_id", "evidence_id", "tool", "arguments", "status", "duration_s", "started")}
    if call["status"] == "ok":
        entry["result_sha256"] = call["result_sha256"]
    else:
        entry["error"] = call["error"]
    return entry


# --- Readable incident report ---------------------------------------------------

def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_report(r):
    title = {"attack": f"Attack ({r['suspected_class']})", "benign": "Benign",
             "insufficient_evidence": "Insufficient evidence"}[r["decision"]]
    d = r["detector"]
    lines = [
        f"# Incident report: {r['case_id']}", "",
        f"**Decision: {title}.** Severity {r['severity']}, certainty {r['certainty']}. "
        f"Response tier: {r['response']['tier'].replace('_', ' ')}.", "",
        "| | |", "|---|---|",
        f"| Case | {r['case_id']} |",
        f"| Decision | {r['decision']} |",
        f"| Suspected class | {r['suspected_class'] or 'none'} |",
        f"| Severity | {r['severity']} |",
        f"| Certainty of this assessment | {r['certainty']} |",
        f"| Detector output | {f'{d['predicted_class']}, score {d['top_score']} ({SCORE_NOTE})' if d else 'none'} |",
        f"| Investigation | {r['investigation_id']}, {r['status']}, assessment written by {r['written_by']} |",
        f"| Finished | {r['finished']} |", ""]
    if r["written_by"] == "harness":
        lines += [f"> The agent did not finish ({cell(r['stop_reason'])}). This assessment was written by the "
                  "harness and interprets no evidence. Send the case to an analyst.", ""]

    j = r["justification"]
    rests_on = ", ".join(f"{e} ({j['tools'][e]})" for e in j["evidence_ids"] if e in j["tools"])
    lines += ["## Decision justification", "", j["text"], "",
              f"Rests on: {rests_on or 'no evidence ID named in the justification'}.", ""]

    lines += ["## Key findings", "",
              "Statements are written by code from the tool results. Notes in italics are the agent's reading.", ""]
    for i, f in enumerate(r["key_findings"], 1):
        records = f" Records: {', '.join(f['records'])}." if f.get("records") else ""
        note = f" *Agent: {f['agent_note']}*" if f["agent_note"] else ""
        lines.append(f"{i}. [{f['evidence_id']}] {f['statement']}{records}{note}")
    if not r["key_findings"]:
        lines.append("None: no tool returned a result.")
    lines.append("")
    if r["model_evidence"]:
        lines += [f"> {r['model_evidence']['caution']}", ""]

    lines += ["## Security interpretation and source citations", ""]
    for s in r["source_citations"]:
        lines += [f"- **{s['passage_id']}** [{s['evidence_id']}]: {s['source_title']}. {s['source_reference']}",
                  f"  *Agent: {s['how_it_relates']}*"]
    lines += (["- None cited."] if not r["source_citations"] else []) + ["", f"> {PASSAGE_NOTE}", ""]

    u = r["uncertainty"]
    lines += ["## Uncertainty", "", u["score_and_certainty"], "", "**Conflicting evidence**", ""]
    lines += [f"- {c}" for c in u["conflicting_evidence"]] or ["- None found by the checks."]
    lines += ["", "**Alternative explanations**", ""] + [f"- {x}" for x in r["alternative_explanations"]]
    lines += ["", "**Limitations**", ""] + [f"- {x}" for x in r["limitations"]] + [""]

    resp = r["response"]
    lines += ["## Recommended response", "",
              f"**Policy ({resp['tier'].replace('_', ' ')}):** {resp['policy']}", "",
              f"**Agent's suggested steps:** {resp['agent_recommendation']}", ""]
    review = r["for_review"]
    if review["steps_beyond_policy"] or review["numbers_not_in_evidence"]:
        lines += ["## For review", ""]
        if review["steps_beyond_policy"]:
            lines.append(f"- The agent suggests containment ({', '.join(review['steps_beyond_policy'])}) that the "
                         "policy tier does not allow. The policy governs.")
        lines += [f"- {n['field']}: the number {n['number']} is not in any tool result." for n in
                  review["numbers_not_in_evidence"]]
        lines.append("")

    lines += ["## Evidence and provenance", "",
              "| Evidence | Call | Tool | Arguments | Status | Time (s) | Result SHA-256 or error |",
              "|---|---|---|---|---|---|---|"]
    for e in r["evidence"]:
        args = ", ".join(f"{k}={v}" for k, v in e["arguments"].items())
        outcome = e["result_sha256"][:16] + "…" if e["status"] == "ok" else e["error"]
        lines.append(f"| {e['evidence_id'] or '–'} | {e['call_id']} | {e['tool']} | {cell(args)} | {e['status']} "
                     f"| {e['duration_s']} | {cell(outcome)} |")
    p = r["provenance"]
    t = p["totals"]
    lines += ["", f"- Model: {p['model']}; runtime: {p['runtime']}.",
              f"- Code SHA-256: {p['code_sha256'][:16]}…; cases: {p['cases']}.",
              f"- Totals: {t['tool_calls']} tool calls, {t['llm_calls']} LLM calls, "
              f"{t['prompt_tokens'] + t['completion_tokens']} tokens, {t['elapsed_s']} s."]
    if p["trace_file"]:
        lines.append(f"- Trace: `{p['trace_file']}` (SHA-256 {(p['trace_sha256'] or '')[:16]}…).")
    v = p["validation"]
    if v:
        lines.append(f"- Validation: {'passed' if v['passed'] else 'FAILED'}, {v['checks'] - len(v['failed'])} of "
                     f"{v['checks']} checks{', with replay of every tool call' if v['replayed'] else ''}"
                     f"{'; failed: ' + ', '.join(v['failed']) if v['failed'] else ''}.")
    return "\n".join(lines) + "\n"
