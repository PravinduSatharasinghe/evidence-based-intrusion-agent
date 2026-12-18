"""Run one investigation with the local LLM, record its trace as it happens, then validate the trace.

Usage:
  python src/investigate.py FLOW-01234 [--cases agent | validation] [--model NAME]
  python src/investigate.py --rerun traces/<trace>.jsonl

--cases agent (default) reads data/agent/cases.parquet, the held-out cases for Part 4.
--cases validation reads the validation flows, for development without touching held-out cases.
--rerun takes the case, case file and model from an earlier trace, runs the case again with a new
investigation ID, and compares the new trace with the old one.

Traces go to traces/<case_id>_<investigation_id>.jsonl. Beside each: the validation report (.validation.json),
the final assessment (.assessment.json) and the incident report (.report.md).
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from agent.harness import Harness
from agent.llm import LocalLLM
from agent.report import build_assessment, render_report
from agent.tools import Toolbox
from agent.trace import TraceRecorder, code_sha256, file_sha256, read_trace
from agent.validate import validate
from config import AGENT_DATA, HIDDEN_FROM_AGENT, KNOWLEDGE, MODELS, PROCESSED, ROOT

TRACES = ROOT / "traces"
CASE_FILES = {"agent": AGENT_DATA / "cases.parquet", "validation": PROCESSED / "features_val.parquet"}


def toolbox(cases):
    flows = pd.read_parquet(CASE_FILES[cases])
    return Toolbox(cases=flows.drop(columns=[c for c in HIDDEN_FROM_AGENT if c in flows]))


def environment(cases, llm):
    data = {"detector": MODELS / "detector.joblib", "benign_reference": AGENT_DATA / "benign_reference.json",
            "knowledge_passages": KNOWLEDGE / "passages.jsonl", "cases": CASE_FILES[cases]}
    return {**llm.describe(), "cases": cases, "python": sys.version.split()[0], "code_sha256": code_sha256(),
            "data_sha256": {name: {"file": path.relative_to(ROOT).as_posix(), "sha256": file_sha256(path)}
                            for name, path in data.items()}}


def brief(result, tool):
    if tool == "run_detector":
        return f"{result['predicted_class']} (scores {result['class_scores']}), model {result['model_id']}"
    if tool == "inspect_traffic":
        unusual = [f"{o['feature']}={o['value']}" for o in result["observations"] if o["unusual"]]
        return f"focus {result['focus']}, {result['unusual_count']} unusual values in the flow; shown: {unusual or 'none'}"
    if tool == "explain_prediction":
        top = ", ".join(f"{c['feature']} {c['contribution']:+}" for c in result["contributions"][:3])
        return f"class {result['target_class']}, logit {result['target_logit']}; top: {top}"
    return "passages " + ", ".join(p["passage_id"] for p in result["passages"])


def show(event):
    kind = event["event"]
    if kind == "investigation_started":
        env = event["environment"]
        print(f"{event['investigation_id']}  case {event['case_id']}  model {env['model']['name']} "
              f"({env['model']['quantisation']}, {env['model']['licence']}) on llama.cpp {env['runtime']['version']}, "
              f"device: {env['generation']['device'] if env['generation']['device'] != 'none' else 'CPU only'}")
    elif kind == "llm_call":
        if event["status"] == "ok":
            print(f"  {event['llm_call_id']}  LLM reply: {event['completion_tokens']} tokens in {event['duration_s']} s "
                  f"(prompt {event['prompt_tokens']}, {event['prompt_tokens_from_cache']} from the server cache)")
        else:
            print(f"  {event['llm_call_id']}  LLM call failed: {event['error']}")
    elif kind == "tool_call":
        outcome = f"{event['evidence_id']}: {brief(event['result'], event['tool'])}" if event["status"] == "ok" \
            else f"FAILED: {event['error']}"
        arguments = ", ".join(f"{k}={v!r}" for k, v in event["arguments"].items())
        print(f"  {event['call_id']}  {event['tool']}({arguments})  {event['duration_s']} s\n"
              f"      why: {event['reason']}\n      -> {outcome}")
    elif kind == "evidence_note":
        print(f"      NOTE ({event['kind']}): {event['text']}")
    elif kind in ("reply_rejected", "harness_note"):
        print(f"      {kind.replace('_', ' ')}: {event.get('reason') or event.get('text')}")
    elif kind == "investigation_finished":
        a, t = event["assessment"], event["totals"]
        print(f"  Finished: {event['status']} ({event['stop_reason']}). Decision {a['decision']}"
              f"{' / ' + a['suspected_class'] if a['suspected_class'] else ''}, severity {a['severity']}, "
              f"certainty {a['certainty']}.\n  {t['tool_calls']} tool calls, {t['llm_calls']} LLM calls, "
              f"{t['prompt_tokens'] + t['completion_tokens']} tokens, {t['elapsed_s']} s")
        show_grounding(event["grounding"], a["justification"])


def show_grounding(g, justification):
    """The scientific justification: the agent's words, with the facts attached from the results."""
    print("\nObserved behaviour")
    for o in g["observed_behaviour"] or [{"none": True}]:
        print("  none" if "none" in o else
              f"  {o['feature']} = {o['value']} ({o['evidence_id']}, records {', '.join(o['record_ids'])}); benign "
              f"reference {o['benign_reference']}{', unusual' if o['unusual'] else ''}.\n    {o['meaning']}")
    print("Model evidence")
    m = g["model_evidence"]
    if m:
        print(f"  {m['method']} for class {m['explained_class']} ({m['evidence_id']}), scale: {m['output_scale']}; "
              f"base {m['base_value']}, logit {m['target_logit']}")
        for side in ("supporting", "opposing"):
            print(f"  {side}: " + (", ".join(f"{c['feature']} = {c['value']} ({c['contribution']:+})"
                                            for c in m[side]) or "none named"))
        print(f"    {m['meaning']}\n  {m['caution']}")
    else:
        print("  none")
    print("Security interpretation")
    for s in g["security_interpretation"] or [{"none": True}]:
        print("  none" if "none" in s else
              f"  {s['passage_id']} ({s['evidence_id']}): {s['source_title']}, {s['source_reference']}\n    {s['how_it_relates']}")
    u = g["uncertainty"]
    print(f"Justification\n  {justification}\nUncertainty\n  {u['score_and_certainty']}")
    for label, items in (("Conflicting evidence", u["conflicting_evidence"]),
                         ("Alternatives", u["alternative_explanations"]), ("Limitations", u["limitations"])):
        print(f"  {label}: " + ("; ".join(items) or "none found"))
    if g["numbers_not_in_evidence"]:
        print("For review, numbers in the agent's text that no result contains: "
              + ", ".join(f"{n['number']} ({n['field']})" for n in g["numbers_not_in_evidence"]))


def print_validation(report):
    print(f"\nValidation: {'PASSED' if report['passed'] else 'FAILED'}")
    for c in report["checks"]:
        detail = c["detail"] if isinstance(c["detail"], str) else "; ".join(c["detail"])
        print(f"  [{'ok' if c['passed'] else 'FAIL'}] {c['check']}: {detail}")
    numbers = report.get("for_review", {}).get("numbers_not_in_evidence", [])
    if numbers:
        print(f"  [review] {len(numbers)} number(s) in the agent's text are not in any result")


def save_validation(trace_path, report):
    path = Path(trace_path).with_suffix(".validation.json")
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def save_incident(trace_path, events, validation):
    """The final assessment (JSON) and the incident report (Markdown), beside the trace (Part 3.3)."""
    trace_path = Path(trace_path)
    assessment = build_assessment(events, validation, trace_path.resolve().relative_to(ROOT).as_posix(),
                                  file_sha256(trace_path))
    json_path, md_path = trace_path.with_suffix(".assessment.json"), trace_path.with_suffix(".report.md")
    json_path.write_text(json.dumps(assessment, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_report(assessment), encoding="utf-8")
    return json_path, md_path


def run(case_id, cases, model):
    box = toolbox(cases)
    if not box.case_exists(case_id):
        sys.exit(f"{case_id} is not in the {cases} case file")
    with LocalLLM(model) as llm, TraceRecorder(TRACES, echo=show) as recorder:
        Harness(llm, box.functions(), box.case_exists, recorder=recorder,
                environment=environment(cases, llm)).investigate(case_id)
    events = read_trace(recorder.path)
    report = validate(events, replay=box.functions())
    print_validation(report)
    print(f"\nTrace: {recorder.path.relative_to(ROOT)}\nValidation: {save_validation(recorder.path, report).relative_to(ROOT)}")
    for path in save_incident(recorder.path, events, report):
        print(f"{'Assessment' if path.suffix == '.json' else 'Incident report'}: {path.relative_to(ROOT)}")
    return recorder.path, report


def compare(old, new):
    """What a rerun should and should not reproduce."""
    def calls(events):
        return [e for e in events if e["event"] == "tool_call"]
    old_calls, new_calls = calls(old), calls(new)
    same_calls = [(c["tool"], c["arguments"]) for c in old_calls] == [(c["tool"], c["arguments"]) for c in new_calls]
    recorded = {(c["tool"], json.dumps(c["arguments"], sort_keys=True)): c["result_sha256"] for c in old_calls}
    repeated = [c for c in new_calls if (c["tool"], json.dumps(c["arguments"], sort_keys=True)) in recorded]
    identical = sum(recorded[(c["tool"], json.dumps(c["arguments"], sort_keys=True))] == c["result_sha256"]
                    for c in repeated)
    decision = [e["assessment"]["decision"] for e in (old[-1], new[-1])]
    print(f"\nRerun of {old[0]['investigation_id']} as {new[0]['investigation_id']}:")
    print(f"  same tool calls in the same order: {'yes' if same_calls else 'no'}")
    print(f"  calls with the same tool and arguments: {len(repeated)}, identical results: {identical}")
    print(f"  decision: {decision[0]} before, {decision[1]} now")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("case_id", nargs="?")
    parser.add_argument("--cases", choices=sorted(CASE_FILES), default="agent")
    parser.add_argument("--model", help="a model name from configs/models.json; default: the selected one")
    parser.add_argument("--rerun", type=Path, help="an earlier trace to run again")
    args = parser.parse_args()
    if args.rerun:
        old = read_trace(args.rerun)
        start = old[0]
        path, _ = run(start["case_id"], start["environment"]["cases"], start["environment"]["llm"])
        compare(old, read_trace(path))
    elif args.case_id:
        run(args.case_id, args.cases, args.model)
    else:
        parser.error("give a case ID or --rerun")


if __name__ == "__main__":
    main()
