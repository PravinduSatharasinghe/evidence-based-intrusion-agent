"""Compare the candidate open models as the agent, on validation cases only.

The test cases stay untouched for Part 4. Two cases per class are drawn with a fixed seed:
one clear (the detector is right and no evidence conflicts) and one difficult (the detector
is wrong or, if it never is for that class, the evidence is weak or conflicting).

Each finished case is saved at once, and a rerun skips the cases already saved.

Usage: python src/compare_llms.py [development | selection] [model ...]
"""
import json
import sys
import time

import pandas as pd
import psutil

from agent.harness import LOW_TOP_SCORE, UNUSUAL_IF_BENIGN, Harness
from agent.llm import LocalLLM
from agent.tools import Toolbox
from config import HIDDEN_FROM_AGENT, MODEL_CLASSES, PROCESSED, ROOT, SEED, load_model_config

OUT = ROOT / "reports" / "part2_3"
# Cases used while fixing the harness: the 7 drawn with seed 42 first, then the final comparison draws new ones.
DEVELOPMENT = ["FLOW-00004", "FLOW-00036"]
DEVELOPMENT_SEED, SELECTION_SEED = SEED, 7


def choose_cases(box, labels, seed):
    rows = []
    for case, truth in labels.items():
        detector, unusual = box.run_detector(case), box.inspect_traffic(case)["unusual_count"]
        predicted, top = detector["predicted_class"], max(detector["class_scores"].values())
        conflict = unusual == 0 if predicted != "benign" else unusual >= UNUSUAL_IF_BENIGN
        rows.append((case, truth, predicted, predicted != truth, conflict or top < LOW_TOP_SCORE))
    table = pd.DataFrame(rows, columns=["case_id", "truth", "predicted", "wrong", "flagged"])
    chosen = []
    for truth in MODEL_CLASSES:
        group = table[table.truth == truth]
        clear = group[~group.wrong & ~group.flagged]
        difficult = group[group.wrong] if group.wrong.any() else group[group.flagged]
        for kind, pool in (("clear", clear), ("difficult", difficult)):
            if len(pool):
                chosen.append({**pool.sample(1, random_state=seed).iloc[0].to_dict(), "kind": kind})
    return chosen


def judge(decision, suspected_class, truth):
    """An attack decision is right only with the right class."""
    if decision == "insufficient_evidence":
        return "undecided"
    return "right" if (suspected_class if decision == "attack" else "benign") == truth else "wrong"


def run(name, box, cases, stage):
    path = OUT / f"{stage}_{name}.jsonl"
    done = {json.loads(line)["case_id"] for line in path.read_text(encoding="utf-8").splitlines()} if path.exists() else set()
    cases = [c for c in cases if c["case_id"] not in done]
    if not cases:
        return
    with LocalLLM(name) as llm:
        process = psutil.Process(llm.process.pid)
        for case in cases:
            llm.calls.clear()
            begun = time.monotonic()
            result = Harness(llm, box.functions(), box.case_exists).investigate(case["case_id"])
            state, final = result.state, result.assessment
            cited = ([o.evidence_id for o in final.observed_behaviour] + [c.evidence_id for c in final.source_citations]
                     + ([final.model_evidence.evidence_id] if final.model_evidence else []))
            known = {s.evidence_id for s in state.succeeded()}
            returned = {p["passage_id"] for s in state.succeeded("retrieve_knowledge") for p in s.result["passages"]}
            passages = [c.passage_id for c in final.source_citations]
            record = {
                "model": name, **{k: case[k] for k in ("case_id", "kind", "truth")}, "detector": case["predicted"],
                "status": result.status, "stop_reason": result.stop_reason, "decision": final.decision,
                "suspected_class": final.suspected_class, "outcome": judge(final.decision, final.suspected_class, case["truth"]),
                "seconds": round(time.monotonic() - begun, 1), "tool_calls": [s.tool for s in state.steps],
                "llm_calls": state.llm_calls, "prompt_tokens": state.prompt_tokens,
                "completion_tokens": state.completion_tokens, "rejections": state.rejections,
                "evidence_cited": len(cited), "evidence_resolved": sum(e in known for e in cited),
                "passages_cited": len(passages), "passages_returned": sum(p in returned for p in passages),
                "assessment": final.model_dump(), "messages": state.messages, "calls": list(llm.calls),
                "server_load_s": llm.load_s, "server_peak_memory_gb": round(peak_memory(process) / 1e9, 2)}
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
            print(f"{name} {case['case_id']} {case['kind']:<9} truth={case['truth']:<10} detector={case['predicted']:<10} "
                  f"{result.status} {final.decision} ({record['outcome']}) {record['seconds']} s", flush=True)


def peak_memory(process):
    """Highest memory the model server has used since it started (Windows peak working set)."""
    info = process.memory_info()
    return getattr(info, "peak_wset", info.rss)


def main(names):
    labels = pd.read_parquet(PROCESSED / "labels_private.parquet")
    flows = pd.read_parquet(PROCESSED / "features_val.parquet").drop(columns=HIDDEN_FROM_AGENT)
    box = Toolbox(cases=flows)
    keep = labels.case_id.isin(flows.case_id) & labels.category.isin(MODEL_CLASSES) & ~labels.case_id.isin(DEVELOPMENT)
    pool = labels[keep].set_index("case_id").category
    development = choose_cases(box, pool, DEVELOPMENT_SEED)
    stage = names.pop(0) if names and names[0] in ("development", "selection") else "selection"
    if stage == "development":
        cases = development
    else:
        cases = choose_cases(box, pool.drop([c["case_id"] for c in development]), SELECTION_SEED)
    OUT.mkdir(parents=True, exist_ok=True)
    print(stage, [c["case_id"] for c in cases], flush=True)
    for name in names or load_model_config()["models"]:
        run(name, box, cases, stage)


if __name__ == "__main__":
    main(sys.argv[1:])
