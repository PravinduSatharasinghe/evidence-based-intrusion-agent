"""Part 4: run the agent on the fixed evaluation cases in one configuration, measuring every investigation.

Usage:
  python src/run_eval.py baseline --run 1
  python src/run_eval.py lean --run 1
  python src/run_eval.py baseline --run 1 --fail-tool explain_prediction --cases-subset diagnostic

Configurations (Part 4.2). Both use the same model, prompt, tools, evidence rules and validation:
  baseline  the agent as built up to Part 3.3: a new llama-server per investigation (nothing cached), a step
            reason of up to 200 characters, and up to 3 passages per search;
  lean      one llama-server for the whole batch, so the system prompt is read once and then reused from the
            server's prompt cache; a step reason of up to 100 characters (the prompt already asks for under
            20 words); up to 2 passages per search.

Measurement boundary for one investigation: from just before the first LLM call to the final assessment,
including every tool call and the knowledge search. Starting llama-server (loading the model) is measured
separately as setup. Validation with replay and the report files are written afterwards, outside the boundary.

--fail-tool makes one tool fail on every call (a diagnostic run, Part 4.1). Its traces are kept apart.

Traces go to traces/part4/<label>/ and measurements to reports/part4/runs/<label>.jsonl, where label is
<configuration>_run<N> (or diagnostic_<tool>_fails_<configuration>). A batch stopped part-way resumes where it
stopped: a case with no measurement line is run again and its partial trace moved to interrupted/.
"""
import argparse
import json
import shutil
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone

from agent.harness import Harness, Limits
from agent.llm import LocalLLM
from agent.meter import Measurement, RaplCounters, idle_power
from agent.trace import TraceRecorder, read_trace
from agent.validate import validate
from config import ROOT
from investigate import environment, save_incident, save_validation, toolbox

CASES = ROOT / "reports" / "part4" / "eval_cases.json"
RUNS = ROOT / "reports" / "part4" / "runs"
CONFIGS = {
    "baseline": {"limits": Limits(), "server": "per_investigation",
                 "change": "none: the agent as built up to Part 3.3"},
    "lean": {"limits": Limits(max_reason_chars=100, max_passages=2), "server": "per_batch",
             "change": "system prompt cached across the batch; step reason up to 100 characters; up to 2 passages"},
}
# The diagnostic subset: two benign (one detector false alarm), two attacks the detector gets right, one detector
# error and one unseen-class case. Chosen from the evaluation set before the diagnostic run.
DIAGNOSTIC = ["FLOW-00235", "FLOW-03556", "FLOW-08232", "FLOW-09623", "FLOW-08941", "FLOW-06602"]


def broken(name):
    def fail(**_):
        raise RuntimeError(f"{name} is unavailable (diagnostic run: this tool fails on every call)")
    return fail


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("config", choices=sorted(CONFIGS))
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--fail-tool", choices=["inspect_traffic", "run_detector", "explain_prediction",
                                                "retrieve_knowledge"])
    parser.add_argument("--cases-subset", choices=["all", "diagnostic"], default="all")
    parser.add_argument("--idle-seconds", type=int, default=60)
    parser.add_argument("--smoke", action="store_true", help="plumbing check on two validation cases, not held-out")
    args = parser.parse_args()

    config = CONFIGS[args.config]
    label = (f"diagnostic_{args.fail_tool}_fails_{args.config}" if args.fail_tool else f"{args.config}_run{args.run}")
    source = "validation" if args.smoke else "agent"
    if args.smoke:
        label = f"smoke_{args.config}"
    cases = json.loads(CASES.read_text(encoding="utf-8"))["cases"]
    if args.smoke:
        cases = ["FLOW-04488", "FLOW-09206"]
    elif args.cases_subset == "diagnostic":
        cases = [c for c in cases if c in DIAGNOSTIC]
    traces, log_path = ROOT / "traces" / "part4" / label, RUNS / f"{label}.jsonl"
    traces.mkdir(parents=True, exist_ok=True)
    RUNS.mkdir(parents=True, exist_ok=True)

    done = set()
    if log_path.exists():
        done = {json.loads(line)["case_id"] for line in log_path.read_text(encoding="utf-8").splitlines()
                if '"investigation"' in line}
    for partial in traces.glob("FLOW-*.jsonl"):  # traces of a case that never got a measurement line
        if partial.name.split("_")[0] not in done:
            (traces / "interrupted").mkdir(exist_ok=True)
            for f in traces.glob(partial.stem + ".*"):
                shutil.move(f, traces / "interrupted" / f.name)
    todo = [c for c in cases if c not in done]
    print(f"{label}: {len(cases)} cases, {len(done)} already measured, {len(todo)} to run")
    if not todo:
        return

    box = toolbox(source)
    functions = box.functions()
    if args.fail_tool:
        functions[args.fail_tool] = broken(args.fail_tool)
    rapl = RaplCounters()
    log = open(log_path, "a", encoding="utf-8")

    def write(record):
        log.write(json.dumps(record) + "\n")
        log.flush()

    write({"event": "batch_started", "time": now(), "label": label, "configuration": args.config,
           "change": config["change"], "server": config["server"], "limits": asdict(config["limits"]),
           "fail_tool": args.fail_tool, "cases_to_run": todo,
           "idle": idle_power(rapl, args.idle_seconds)})

    shared = None
    if config["server"] == "per_batch":
        with Measurement(rapl) as setup:
            shared = LocalLLM().__enter__()
        write({"event": "setup", "time": now(), "what": "start llama-server and load the model, once per batch",
               **setup.result})
    try:
        for case_id in todo:
            llm = shared
            if llm is None:
                with Measurement(rapl) as setup:
                    llm = LocalLLM().__enter__()
            env = environment(source, llm) | {"configuration": args.config, "configuration_change": config["change"],
                                               "diagnostic": {"failing_tool": args.fail_tool} if args.fail_tool else None}
            with TraceRecorder(traces) as recorder:
                harness = Harness(llm, functions, box.case_exists, limits=config["limits"], recorder=recorder,
                                  environment=env)
                with Measurement(rapl, llm.process.pid) as m:
                    investigation = harness.investigate(case_id)
            if shared is None:
                llm.__exit__()
            begun = time.monotonic()
            events = read_trace(recorder.path)
            report = validate(events, replay=box.functions())  # replay with the working tools
            save_validation(recorder.path, report)
            save_incident(recorder.path, events, report)
            totals = events[-1]["totals"]
            write({"event": "investigation", "time": now(), "case_id": case_id,
                   "investigation_id": investigation.state.investigation_id,
                   "trace": recorder.path.relative_to(ROOT).as_posix(), "status": investigation.status,
                   "decision": investigation.assessment.decision,
                   "suspected_class": investigation.assessment.suspected_class,
                   "assessment_source": investigation.assessment_source, "validation_passed": report["passed"],
                   **totals, "measured": m.result,
                   "setup": setup.result if shared is None else "per batch",
                   "after_boundary_s": round(time.monotonic() - begun, 2)})
            print(f"{case_id}: {investigation.status}, {investigation.assessment.decision} "
                  f"{investigation.assessment.suspected_class or ''} | {m.result['seconds']} s, "
                  f"{m.result['energy_j']['total']} J | validation {'passed' if report['passed'] else 'FAILED'}",
                  flush=True)
    finally:
        if shared is not None:
            shared.__exit__()
        write({"event": "batch_finished", "time": now()})
        log.close()
        rapl.close()


if __name__ == "__main__":
    sys.exit(main())
