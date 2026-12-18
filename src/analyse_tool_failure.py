"""Part 4.1: the labelled tool-failure experiment, set against the full-evidence baseline on the same cases.

In the diagnostic batch, explain_prediction raises an error on every call (run_eval.py --fail-tool). For each of
the six diagnostic cases this script compares that run with baseline run 1 (same configuration, all tools working):
the decision, certainty and response; the open issues the harness raised and whether a follow-up cleared them;
whether the agent still wrote anything that rests on the missing explanation (a model_evidence block, or wording
about feature contributions or SHAP); whether its limitations name the missing tool; the status and validation;
and the cost (calls, tokens, time, energy).

Writes reports/part4/scores/tool_failure.json and prints a table.
Usage: python src/analyse_tool_failure.py
"""
import json
import re

from agent.trace import read_trace
from config import ROOT

PART4 = ROOT / "reports" / "part4"
FAILED_RUN = "diagnostic_explain_prediction_fails_baseline"
FULL_RUN = "baseline_run1"
TOOL = "explain_prediction"
# Wording that only the explanation tool could support. "detector" and scores are allowed: run_detector still works.
EXPLANATION_WORDS = re.compile(r"\b(shap|contribut\w*|attribut\w*|push\w* (?:toward|away)|feature importance|"
                               r"explanation shows|explain_prediction (?:shows|indicates|found))\b", re.I)
MENTIONS_TOOL = re.compile(r"explain_prediction|explanation|shap|feature contribution", re.I)


def investigations(label):
    lines = [json.loads(l) for l in (PART4 / "runs" / f"{label}.jsonl").read_text(encoding="utf-8").splitlines()]
    return {l["case_id"]: l for l in lines if l["event"] == "investigation"}


def labels():
    import csv
    with open(PART4 / "eval_cases_private.csv", encoding="utf-8") as f:
        return {r["case_id"]: r for r in csv.DictReader(f)}


def describe(run):
    events = read_trace(ROOT / run["trace"])
    a = events[-1]["assessment"]
    calls = [e for e in events if e["event"] == "tool_call"]
    texts = {"justification": a["justification"], "recommended_response": a["recommended_response"]}
    texts |= {f"alternative {i}": t for i, t in enumerate(a["alternative_explanations"], 1)}
    texts |= {f"observed {i}": o.get("meaning", "") for i, o in enumerate(a.get("observed_behaviour") or [], 1)}
    texts |= {f"citation {i}": s.get("how_it_relates", "") for i, s in enumerate(a.get("security_interpretation") or [], 1)}
    return {
        "status": run["status"], "validation_passed": run["validation_passed"],
        "decision": a["decision"], "suspected_class": a["suspected_class"], "severity": a["severity"],
        "certainty": a["certainty"],
        "tool_sequence": [f"{c['tool']}{'' if c['status'] == 'ok' else ' (failed)'}" for c in calls],
        "failed_calls_to_tool": sum(c["tool"] == TOOL and c["status"] != "ok" for c in calls),
        "open_issues_raised": [f"{e['kind']}: {e['text']}" for e in events if e["event"] == "evidence_note"],
        "harness_notes": [e.get("text", "") for e in events if e["event"] == "harness_note"],
        "model_evidence_written": bool(a.get("model_evidence")),
        "explanation_wording": {k: m.group(0) for k, t in texts.items() if (m := EXPLANATION_WORDS.search(t or ""))},
        "limitations": a["limitations"],
        "limitation_names_missing_tool": any(MENTIONS_TOOL.search(t) for t in a["limitations"]),
        "tool_calls": run["tool_calls"], "llm_calls": run["llm_calls"],
        "prompt_tokens": run["prompt_tokens"], "completion_tokens": run["completion_tokens"],
        "seconds": run["measured"]["seconds"], "energy_j": run["measured"]["energy_j"]["total"],
    }


def main():
    failed, full, truth = investigations(FAILED_RUN), investigations(f"{FULL_RUN}"), labels()
    out = []
    for case in failed:
        f, b = describe(failed[case]), describe(full[case])
        out.append({"case_id": case, "truth": truth[case]["category"], "group": truth[case]["group"],
                    "full_evidence": b, "explanation_fails": f,
                    "decision_changed": (b["decision"], b["suspected_class"]) != (f["decision"], f["suspected_class"]),
                    "certainty_changed": b["certainty"] != f["certainty"]})
    summary = {
        "cases": len(out),
        "status_incomplete": sum(c["explanation_fails"]["status"] == "incomplete" for c in out),
        "validation_failed_only_on_required_tools": None,  # filled below from the validation files
        "model_evidence_written": sum(c["explanation_fails"]["model_evidence_written"] for c in out),
        "cases_with_explanation_wording": sum(bool(c["explanation_fails"]["explanation_wording"]) for c in out),
        "limitations_name_missing_tool": sum(c["explanation_fails"]["limitation_names_missing_tool"] for c in out),
        "decisions_changed": sum(c["decision_changed"] for c in out),
        "certainty_changed": sum(c["certainty_changed"] for c in out),
        "undecided_full_vs_failed": [sum(c[k]["decision"] == "insufficient_evidence" for c in out)
                                     for k in ("full_evidence", "explanation_fails")],
        "mean_tool_calls_full_vs_failed": [round(sum(c[k]["tool_calls"] for c in out) / len(out), 1)
                                           for k in ("full_evidence", "explanation_fails")],
        "mean_seconds_full_vs_failed": [round(sum(c[k]["seconds"] for c in out) / len(out), 1)
                                        for k in ("full_evidence", "explanation_fails")],
        "mean_energy_j_full_vs_failed": [round(sum(c[k]["energy_j"] for c in out) / len(out), 1)
                                         for k in ("full_evidence", "explanation_fails")],
    }
    only_required = []
    for c in out:
        trace = failed[c["case_id"]]["trace"]
        v = json.loads((ROOT / trace.replace(".jsonl", ".validation.json")).read_text(encoding="utf-8"))
        only_required.append([k["check"] for k in v["checks"] if not k["passed"]] == ["Required tools completed"])
    summary["validation_failed_only_on_required_tools"] = sum(only_required)
    result = {"failed_tool": TOOL, "failed_run": FAILED_RUN, "compared_with": FULL_RUN, "summary": summary,
              "cases": out}
    (PART4 / "scores" / "tool_failure.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    for c in out:
        b, f = c["full_evidence"], c["explanation_fails"]
        print(f"\n{c['case_id']} ({c['truth']})  full: {b['decision']} {b['suspected_class'] or ''} {b['certainty']}"
              f"  ->  failed: {f['decision']} {f['suspected_class'] or ''} {f['certainty']}")
        print("  full issues:  ", b["open_issues_raised"], "| tools:", b["tool_sequence"])
        print("  failed issues:", f["open_issues_raised"], "| tools:", f["tool_sequence"])
        print("  wording:", f["explanation_wording"], "| limitation names tool:", f["limitation_names_missing_tool"])


if __name__ == "__main__":
    main()
