"""Part 5: the demonstration run for the video. One live investigation, shown in the five steps the brief lists.

  1/5  the open model and the local execution environment (the weights file is checked against its SHA-256);
  2/5  the held-out cases (IDs only, labels hidden) and the investigation request;
  3/5  the investigation as it runs: every LLM call and tool call with its call ID, evidence ID and returned
       evidence: traffic observations against the benign reference, detector prediction, SHAP explanation and
       retrieved passages;
  4/5  the final assessment: decision, findings with evidence IDs, citations, justification, uncertainty,
       alternatives, limitations and the recommended response;
  5/5  the execution validation (13 checks, with replay of every tool call), this run's measured resources, and
       the baseline vs lean comparison from Part 4.

It uses the standard (baseline) configuration and the same harness, tools, validation and report code as every
other run; only the printing differs. The trace and its files go to traces/demo/.

Usage: python src/demo.py FLOW-08232 [--pause]
  --pause waits for Enter before each step, to pace a screen recording.
"""
import argparse
import hashlib
import json
import platform
import sys
import textwrap
import winreg

import psutil

from agent.harness import Harness
from agent.llm import LocalLLM
from agent.meter import Measurement, RaplCounters
from agent.trace import TraceRecorder, file_sha256, read_trace
from agent.validate import validate
from config import AGENT_DATA, ROOT, load_model_config
from investigate import CASE_FILES, environment, save_incident, save_validation, toolbox

WIDTH = 108
TRACES = ROOT / "traces" / "demo"
LABEL_COLUMNS = {"label", "category", "attack_type", "attack_cat", "class", "split", "is_attack"}


def say(text="", indent=0):
    pad = " " * indent
    for line in str(text).splitlines() or [""]:
        print(textwrap.fill(line, WIDTH, initial_indent=pad, subsequent_indent=pad + "  ") if line else "", flush=True)


def step(number, title, pause):
    if pause:
        input(f"\n[Enter] step {number}/5 ")
    print("\n" + "=" * WIDTH)
    print(f" STEP {number}/5  {title}")
    print("=" * WIDTH, flush=True)


def cpu_name():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    except OSError:
        return platform.processor()


def show_environment(llm):
    config = load_model_config()
    m, g, r = llm.model, llm.settings, config["runtime"]
    say(f"Agent LLM      {m['name']} by {m['developer']}, {m['parameters'] / 1e9:.2f} B parameters, {m['quantisation']}")
    say(f"Licence        {m['licence']} (open weights)   source: {m['source']}")
    say(f"Weights file   {llm.weights}  ({llm.weights.stat().st_size / 2**30:.2f} GiB)")
    say("Checking the weights file against its published SHA-256 ...")
    digest = hashlib.sha256()
    with open(llm.weights, "rb") as f:
        while chunk := f.read(2**24):
            digest.update(chunk)
    ok = digest.hexdigest() == m["sha256"]
    say(f"SHA-256        {digest.hexdigest()[:32]}...  {'MATCHES' if ok else 'DOES NOT MATCH'} {m['repo']}")
    say(f"Runtime        {r['name']} {r['version']} ({r['licence']}), llama-server on 127.0.0.1 only: nothing leaves "
        f"this machine")
    say(f"Generation     temperature {g['temperature']}, seed {g['seed']}, context {g['context_tokens']} tokens, "
        f"{g['threads']} CPU threads, GPU not used")
    say(f"Hardware       {cpu_name()}, {psutil.cpu_count(False)} cores / {psutil.cpu_count()} threads, "
        f"{psutil.virtual_memory().total / 2**30:.1f} GB RAM, {platform.system()} {platform.release()}")
    say("Detector       logistic regression trained in Part 1 (scikit-learn), explained with exact linear SHAP")
    say("Knowledge      85 passages from 15 security sources, searched locally with BM25")
    if not ok:
        sys.exit("the weights file does not match its published hash")


def show_cases(case_id, flows):
    ids = json.loads((ROOT / "reports" / "part4" / "eval_cases.json").read_text(encoding="utf-8"))["cases"]
    say(f"Held-out evaluation cases ({len(ids)}, IDs only; their labels are kept in a file the agent cannot read):")
    for i in range(0, len(ids), 6):
        say("  " + "  ".join(f"[{c}]" if c == case_id else f" {c} " for c in ids[i:i + 6]))
    hidden = LABEL_COLUMNS & set(flows.columns)
    say(f"The agent's tools read {CASE_FILES['agent'].relative_to(ROOT).as_posix()}: {len(flows)} flows, "
        f"{len(flows.columns)} fields, label fields: {sorted(hidden) or 'none'}")
    if hidden:
        sys.exit(f"label fields visible to the agent: {hidden}")
    say("")
    say(f">>> Investigation request: investigate held-out flow {case_id} and decide benign, attack or "
        f"insufficient evidence.")


def show_event(event):
    kind = event["event"]
    if kind == "investigation_started":
        say(f"{event['investigation_id']} started for {event['case_id']}. Required tools: "
            f"{', '.join(event['required_tools'])}. Limits: {event['limits']['max_tool_calls']} tool calls, "
            f"{event['limits']['max_llm_calls']} LLM calls, {event['limits']['max_total_tokens']} tokens, "
            f"{event['limits']['max_seconds']} s.")
    elif kind == "llm_call":
        if event["status"] == "ok":
            say(f"\n{event['llm_call_id']}  the LLM chose its next step: {event['completion_tokens']} tokens written in "
                f"{event['duration_s']} s (prompt {event['prompt_tokens']} tokens)")
        else:
            say(f"\n{event['llm_call_id']}  LLM call failed: {event['error']}")
    elif kind == "tool_call":
        arguments = ", ".join(f"{k}={v!r}" for k, v in event["arguments"].items())
        say(f"{event['call_id']}  TOOL {event['tool']}({arguments})", 2)
        say(f"status {event['status']}, ran in {event['duration_s']} s; why (agent): {event['reason']}", 6)
        if event["status"] != "ok":
            say(f"FAILED: {event['error']}", 6)
            return
        say(f"returned evidence {event['evidence_id']}:", 6)
        show_result(event["tool"], event["result"])
    elif kind == "evidence_note":
        say(f"HARNESS NOTE ({event['kind']}): {event['text']}", 6)
    elif kind in ("reply_rejected", "harness_note"):
        say(f"{kind.replace('_', ' ')}: {event.get('reason') or event.get('text')}", 6)
    elif kind == "investigation_finished":
        t = event["totals"]
        say(f"\nFinished: {event['status']} ({event['stop_reason']}). {t['tool_calls']} tool calls, {t['llm_calls']} "
            f"LLM calls, {t['prompt_tokens']} prompt + {t['completion_tokens']} written tokens, {t['elapsed_s']} s.")


def show_result(tool, r):
    if tool == "inspect_traffic":
        say(f"traffic view '{r['focus']}', records {', '.join(r['record_ids'])}; benign reference from training data:", 8)
        for o in r["observations"]:
            mark = "UNUSUAL" if o["unusual"] else "       "
            say(f"{mark}  {o['feature']:<20} = {str(o['value']):<14} benign: {o['benign_reference']}", 8)
    elif tool == "run_detector":
        scores = ", ".join(f"{k} {v}" for k, v in r["class_scores"].items())
        say(f"predicted class {r['predicted_class'].upper()}   class scores: {scores}", 8)
        say(f"model {r['model_id']}", 8)
    elif tool == "explain_prediction":
        say(f"{r['method']}, class {r['target_class']}; scale: {r['output_scale']}", 8)
        say(f"base value {r['base_value']}, logit {r['target_logit']}", 8)
        for c in r["contributions"]:
            say(f"{c['contribution']:+8.3f}  {c['feature']} = {c['value']}  ({c['effect']})", 8)
        say(f"{r['other_features_total']:+8.3f}  all other features together", 8)
    elif tool == "retrieve_knowledge":
        for p in r["passages"]:
            say(f"{p['passage_id']}  {p['source_title']}  ({p['source_reference']})", 8)
            say(f'"{textwrap.shorten(p["text"], 260)}"', 10)


def show_assessment(a):
    say(f"DECISION: {a['decision'].upper()}{' / ' + a['suspected_class'] if a['suspected_class'] else ''}   "
        f"severity {a['severity']}   certainty of this assessment: {a['certainty']}   status: {a['status']}")
    d = a["detector"]
    if d:
        say(f"Detector [{d['evidence_id']}]: {d['predicted_class']} {d['top_score']} ({d['note']})")
    say("\nJustification (agent), resting on " + ", ".join(f"{e} ({t})" for e, t in a["justification"]["tools"].items())
        + ":")
    say(a["justification"]["text"], 2)
    say("\nKey findings (statements written by code from the results; the agent's reading after 'agent:'):")
    for f in a["key_findings"]:
        say(f"[{f['evidence_id']}] {f['statement']}" + (f"  agent: {f['agent_note']}" if f.get("agent_note") else ""), 2)
    say("\nSecurity interpretation, with passage IDs and sources:")
    for s in a["source_citations"]:
        say(f"[{s['evidence_id']}] {s['passage_id']}, {s['source_title']}, {s['source_reference']}", 2)
        say(f"agent: {s['how_it_relates']}", 6)
    u = a["uncertainty"]
    say("\nUncertainty:")
    say(u["score_and_certainty"], 2)
    say("Conflicting evidence: " + ("; ".join(u["conflicting_evidence"]) or "none found by the checks"), 2)
    say("Alternative explanations:", 2)
    for x in a["alternative_explanations"]:
        say(f"- {x}", 4)
    say("Limitations:", 2)
    for x in a["limitations"]:
        say(f"- {x}", 4)
    r = a["response"]
    say(f"\nRecommended response (tier {r['tier']}): {r['policy']}")
    say(f"agent: {r['agent_recommendation']}", 2)


def show_validation(report):
    say(f"Execution validation: {'PASSED' if report['passed'] else 'FAILED'}  "
        f"({sum(c['passed'] for c in report['checks'])} of {len(report['checks'])} checks)")
    for c in report["checks"]:
        detail = c["detail"] if isinstance(c["detail"], str) else "; ".join(c["detail"])
        say(f"[{'ok' if c['passed'] else 'FAIL'}] {c['check']}: {detail}", 2)
    numbers = report.get("for_review", {}).get("numbers_not_in_evidence", [])
    if numbers:
        say(f"[review] numbers in the agent's text that no result contains: "
            + ", ".join(f"{n['number']} ({n['field']})" for n in numbers), 2)


def show_resources(setup, m, totals):
    say("")
    say("This run (measured with the processor's RAPL energy counters, package + DRAM; one run, including anything")
    say("else the laptop was doing at the time):")
    say(f"setup, start llama-server and load the model: {setup['seconds']} s, {setup['energy_j']['total']} J", 2)
    say(f"investigation: {m['seconds']} s, {m['energy_j']['total']} J ({m['energy_j']['total'] / 3600:.2f} Wh), "
        f"{totals['prompt_tokens']} prompt + {totals['completion_tokens']} written tokens, "
        f"{totals['llm_calls']} LLM calls, {totals['tool_calls']} tool calls", 2)
    c = json.loads((ROOT / "reports" / "part4" / "scores" / "comparison.json").read_text(encoding="utf-8"))
    p = c["paired"]
    say("\nPart 4: baseline vs lean (prompt cache + shorter step reasons + 2 passages), same 24 held-out cases,")
    say("same laptop, 2 runs each (48 investigations per configuration); mean per investigation, steady state:")
    rows = [("Time (s)", "seconds", 0), ("Energy (J)", "energy_j", 0), ("Prompt tokens reused from cache",
            "cached_prompt_tokens", 0), ("Tokens written", "completion_tokens", 0), ("LLM calls", "llm_calls", 1),
            ("Tool calls", "tool_calls", 1)]
    say(f"{'':<34}{'Baseline':>10}{'Lean':>10}{'Change':>10}   95% CI of the difference", 2)
    for name, key, digits in rows:
        q = p[key]
        say(f"{name:<34}{q['baseline_mean']:>10,.{digits}f}{q['lean_mean']:>10,.{digits}f}"
            f"{q['change_percent']:>+9.1f}%   {q['difference_ci95'][0]:+,.{digits}f} to "
            f"{q['difference_ci95'][1]:+,.{digits}f}", 2)
    changed = c["decisions"]["baseline_vs_lean_changed"]
    say(f"Quality: same accuracy (0.55), macro F1 (0.68) and false-positive rate (2/7) on the 20 trained-class "
        f"cases; {len(changed)} borderline cases changed decision ({', '.join(x['case_id'] for x in changed)}). "
        f"Peak memory: same model and context in both, no saving claimed.", 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("case_id")
    parser.add_argument("--pause", action="store_true")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    box = toolbox("agent")
    if not box.case_exists(args.case_id):
        sys.exit(f"{args.case_id} is not a held-out case")
    rapl = RaplCounters()
    try:
        step(1, "Open model and local execution environment", args.pause)
        with Measurement(rapl) as setup:
            llm = LocalLLM().__enter__()
        try:
            show_environment(llm)
            step(2, "Select a held-out case and submit the investigation request", args.pause)
            show_cases(args.case_id, box.cases)
            step(3, "Live investigation: the agent chooses and calls the tools", args.pause)
            with TraceRecorder(TRACES, echo=show_event) as recorder:
                harness = Harness(llm, box.functions(), box.case_exists, recorder=recorder,
                                  environment=environment("agent", llm) | {"demo": True})
                with Measurement(rapl, llm.process.pid) as m:
                    harness.investigate(args.case_id)
        finally:
            llm.__exit__()
        events = read_trace(recorder.path)
        report = validate(events, replay=box.functions())
        save_validation(recorder.path, report)
        json_path, md_path = save_incident(recorder.path, events, report)
        assessment = json.loads(json_path.read_text(encoding="utf-8"))
        step(4, "Final assessment", args.pause)
        show_assessment(assessment)
        say(f"\nIncident report: {md_path.relative_to(ROOT).as_posix()}")
        step(5, "Execution validation and resource use", args.pause)
        show_validation(report)
        say(f"Trace: {recorder.path.relative_to(ROOT).as_posix()} (SHA-256 {file_sha256(recorder.path)[:16]}...)\n")
        show_resources(setup.result, m.result, events[-1]["totals"])
    finally:
        rapl.close()


if __name__ == "__main__":
    main()
