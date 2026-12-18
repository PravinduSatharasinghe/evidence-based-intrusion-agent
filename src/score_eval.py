"""Part 4: score evaluation runs from their traces, assessments, validation reports and measurements.

Usage: python src/score_eval.py LABEL [LABEL ...]      e.g. baseline_run1 lean_run1
Writes reports/part4/scores/<label>.json for each, and prints a summary.

How cases are counted (stated here so no case is dropped silently):
  - The agent's label is its decision: benign; for an attack, its suspected class; "undecided" for
    insufficient_evidence. An undecided case counts as wrong in accuracy and macro F1 (it lowers the recall of
    its true class), and coverage is reported beside them. Accuracy on the decided cases alone is also given.
  - An incomplete investigation is scored with the assessment it ended with (the harness writes
    insufficient_evidence when the agent did not finish), so it is never left out.
  - Main metrics use the 20 cases of the trained classes. The 4 unseen-class (probe) cases are reported apart:
    the agent can only call them an attack of class "other" or of a trained class.
  - False-positive rate: benign cases decided "attack", over all benign cases. Benign cases left undecided are
    not false positives; they are counted in the abstention rate and shown separately.

Execution evidence:
  - required tools completed: investigations with a successful call to each of the four tools;
  - references that resolve: every evidence ID, feature and passage the agent's assessment points at
    (observed behaviour, model evidence, citations, rests_on, IDs named in its texts), checked against the
    results in its own trace;
  - unsupported numbers (automated part of the unsupported-claim rate): numbers the agent wrote that no tool
    result contains, over all numbers it wrote. The rest of the claim check is the manual audit.
"""
import argparse
import json
import statistics

import pandas as pd
from sklearn.metrics import f1_score

from agent.grounding import agent_texts, mentioned_ids, numbers_in, numbers_not_in_evidence, reference_problems
from agent.schemas import TOOL_SPECS
from agent.trace import read_trace
from config import MODEL_CLASSES, ROOT

PART4 = ROOT / "reports" / "part4"


def load_run(label):
    lines = [json.loads(l) for l in (PART4 / "runs" / f"{label}.jsonl").read_text(encoding="utf-8").splitlines()]
    out, idle = [], None
    for line in lines:
        if line["event"] == "batch_started":
            idle = line["idle"]
        if line["event"] != "investigation":
            continue
        trace = ROOT / line["trace"]
        events = read_trace(trace)
        out.append({**line, "idle": idle, "events": events,
                    "assessment": events[-1]["assessment"], "source": events[-1]["assessment_source"],
                    "validation": json.loads(trace.with_suffix(".validation.json").read_text(encoding="utf-8"))})
    return out


def results_of(events):
    return {e["evidence_id"]: {"tool": e["tool"], "call_id": e["call_id"], "result": e["result"]}
            for e in events if e["event"] == "tool_call" and e["status"] == "ok"}


def references(a):
    """One reference per item the assessment points at: each observation (an ID and a feature in it), the model
    evidence, each citation (an ID and a passage it returned), each rests_on ID, each evidence ID named in a text."""
    n = len(a.get("observed_behaviour", [])) + (1 if a.get("model_evidence") else 0)
    n += len(a.get("source_citations", [])) + len(a.get("rests_on", []))
    return n + sum(len(mentioned_ids(text)) for _, text in agent_texts(a))


def label_of(a):
    return {"benign": "benign", "insufficient_evidence": "undecided"}.get(a["decision"]) or a["suspected_class"]


def quality(rows):
    truth = [r["category"] for r in rows]
    agent = [r["agent_label"] for r in rows]
    detector = [r["predicted_class"] for r in rows]
    decided = [r for r in rows if r["agent_label"] != "undecided"]
    benign = [r for r in rows if r["category"] == "benign"]

    def scores(pred):
        return {"accuracy": round(sum(p == t for p, t in zip(pred, truth)) / len(rows), 4),
                "macro_f1": round(f1_score(truth, pred, labels=MODEL_CLASSES, average="macro", zero_division=0), 4),
                "per_class_f1": dict(zip(MODEL_CLASSES, (round(x, 4) for x in f1_score(
                    truth, pred, labels=MODEL_CLASSES, average=None, zero_division=0)))),
                "attack_vs_benign_accuracy": round(sum((p == "benign") == (t == "benign") and p != "undecided"
                                                       for p, t in zip(pred, truth)) / len(rows), 4)}
    return {
        "cases": len(rows),
        "agent": scores(agent) | {
            "coverage": round(len(decided) / len(rows), 4),
            "accuracy_on_decided": round(sum(r["agent_label"] == r["category"] for r in decided) / len(decided), 4)
            if decided else None,
            "false_positive_rate": round(sum(r["decision"] == "attack" for r in benign) / len(benign), 4),
            "benign_undecided_rate": round(sum(r["agent_label"] == "undecided" for r in benign) / len(benign), 4),
            "abstention_rate": round(sum(r["agent_label"] == "undecided" for r in rows) / len(rows), 4),
            "incomplete_rate": round(sum(r["status"] != "completed" for r in rows) / len(rows), 4)},
        "detector_same_cases": scores(detector) | {
            "false_positive_rate": round(sum(r["predicted_class"] != "benign" for r in benign) / len(benign), 4)},
        "on_detector_errors": {
            "cases": sum(r["predicted_class"] != r["category"] for r in rows),
            "agent_right": sum(r["predicted_class"] != r["category"] and r["agent_label"] == r["category"] for r in rows),
            "agent_undecided": sum(r["predicted_class"] != r["category"] and r["agent_label"] == "undecided" for r in rows)},
        "on_detector_right": {
            "cases": sum(r["predicted_class"] == r["category"] for r in rows),
            "agent_right": sum(r["predicted_class"] == r["category"] and r["agent_label"] == r["category"] for r in rows),
            "agent_undecided": sum(r["predicted_class"] == r["category"] and r["agent_label"] == "undecided" for r in rows)},
    }


def spread(values):
    values = [v for v in values if v is not None]
    if not values:
        return None
    return {"mean": round(statistics.mean(values), 2), "sd": round(statistics.stdev(values), 2) if len(values) > 1
            else 0.0, "min": round(min(values), 2), "max": round(max(values), 2), "n": len(values)}


def score(label):
    labels = pd.read_csv(PART4 / "eval_cases_private.csv").set_index("case_id")
    rows = []
    for run in load_run(label):
        a, events = run["assessment"], run["events"]
        results = results_of(events)
        by_agent = run["source"] == "agent"
        problems = reference_problems(a, results, require_model_evidence=False) if by_agent else []
        written = [n for _, text in agent_texts(a) for n in numbers_in(text)] if by_agent else []
        m, idle = run["measured"], run["idle"]
        idle_w = idle["package_w"] + idle["dram_w"]
        rows.append({
            "case_id": run["case_id"], **labels.loc[run["case_id"], ["group", "category", "attack_type",
                                                                     "predicted_class", "top_score"]].to_dict(),
            "decision": a["decision"], "suspected_class": a["suspected_class"], "certainty": a["certainty"],
            "severity": a["severity"], "agent_label": label_of(a), "status": run["status"],
            "assessment_source": run["source"], "validation_passed": run["validation"]["passed"],
            "required_tools_completed": all(any(r["tool"] == t for r in results.values()) for t in TOOL_SPECS),
            "references": references(a) if by_agent else 0, "unresolved_references": len(problems),
            "numbers_written": len(written),
            "numbers_unsupported": len(numbers_not_in_evidence(a, results)) if by_agent else 0,
            "seconds": m["seconds"], "energy_j": m["energy_j"]["total"],
            "energy_above_idle_j": round(m["energy_j"]["total"] - idle_w * m["seconds"], 1),
            "package_j": m["energy_j"]["package"], "dram_j": m["energy_j"]["dram"],
            "prompt_tokens": run["prompt_tokens"], "completion_tokens": run["completion_tokens"],
            "cached_prompt_tokens": sum(e.get("prompt_tokens_from_cache") or 0 for e in events
                                        if e["event"] == "llm_call" and e["status"] == "ok"),
            "llm_calls": run["llm_calls"], "tool_calls": run["tool_calls"],
            "rejected_replies": run["rejected_replies"],
            "peak_rss_mb": m["peak_rss_mb"]["together"], "peak_rss_server_mb": m["peak_rss_mb"].get("llama_server"),
            "cpu_s": sum(m["cpu_s"].values()),
            "setup_s": run["setup"]["seconds"] if isinstance(run["setup"], dict) else None,
            "setup_j": run["setup"]["energy_j"]["total"] if isinstance(run["setup"], dict) else None,
            "trace": run["trace"]})
    frame = pd.DataFrame(rows)
    trained, probe = frame[frame["category"] != "probe"], frame[frame["category"] == "probe"]
    total_refs = int(frame["references"].sum())
    numbers = int(frame["numbers_written"].sum())
    out = {
        "label": label, "investigations": len(frame),
        "quality_trained_classes": quality(trained.to_dict("records")) if len(trained) else None,
        "unseen_class_probe": {
            "cases": len(probe), "called_attack": int((probe["decision"] == "attack").sum()),
            "called_other": int((probe["suspected_class"] == "other").sum()),
            "called_benign": int((probe["decision"] == "benign").sum()),
            "undecided": int((probe["decision"] == "insufficient_evidence").sum()),
            "detector_called_attack": int((probe["predicted_class"] != "benign").sum())},
        "execution_evidence": {
            "required_tools_completed": f"{int(frame['required_tools_completed'].sum())}/{len(frame)}",
            "validation_passed": f"{int(frame['validation_passed'].sum())}/{len(frame)}",
            "written_by_agent": f"{int((frame['assessment_source'] == 'agent').sum())}/{len(frame)}",
            "references_resolving": f"{total_refs - int(frame['unresolved_references'].sum())}/{total_refs}",
            "unsupported_numbers": f"{int(frame['numbers_unsupported'].sum())}/{numbers}",
            "unsupported_number_rate": round(frame["numbers_unsupported"].sum() / numbers, 4) if numbers else None},
        "resources_per_investigation": {k: spread(frame[k].tolist()) for k in (
            "seconds", "energy_j", "energy_above_idle_j", "package_j", "dram_j", "prompt_tokens",
            "completion_tokens", "cached_prompt_tokens", "llm_calls", "tool_calls", "peak_rss_mb",
            "peak_rss_server_mb", "cpu_s", "setup_s", "setup_j")},
        "cases": rows,
    }
    (PART4 / "scores").mkdir(exist_ok=True)
    (PART4 / "scores" / f"{label}.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("labels", nargs="+")
    for label in parser.parse_args().labels:
        out = score(label)
        print(f"\n== {label}")
        print(json.dumps({k: v for k, v in out.items() if k != "cases"}, indent=1))
        print(pd.DataFrame(out["cases"])[["case_id", "group", "category", "predicted_class", "agent_label",
                                          "certainty", "status", "validation_passed", "seconds", "energy_j"]
                                         ].to_string(index=False))


if __name__ == "__main__":
    main()
