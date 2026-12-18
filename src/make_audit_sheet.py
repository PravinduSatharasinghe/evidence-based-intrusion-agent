"""Part 4.1: build the manual audit worksheet. The judging is done by a person, not by a model.

For each audited investigation, every claim the agent wrote is put next to the exact evidence it should rest on:
the observed value and benign reference, the explanation's contributions, the passage text it cites, or the results
its decision rests on. Mechanical checks are filled in by code (numbers found in the results, sign of each named
contribution). The judgement columns are left empty for the auditor.

Writes:
  reports/part4/audit/audit_worksheet.md   the claims with their evidence, to read;
  reports/part4/audit/audit_judgements.csv one row per claim: fill in "judgement" (supported, partly,
                                           unsupported) and a note; plus one row per case for the
                                           questions on alternatives and uncertainty.
Usage: python src/make_audit_sheet.py LABEL CASE [CASE ...]
"""
import argparse
import csv
import json

from agent.grounding import agent_texts, numbers_in, numbers_not_in_evidence
from agent.trace import read_trace
from config import ROOT

AUDIT = ROOT / "reports" / "part4" / "audit"
QUESTIONS = [
    ("decision", "Is the decision (and class, if any) supported by the evidence as a whole?"),
    ("alternatives", "Are the alternative explanations plausible and relevant to this decision?"),
    ("uncertainty", "Do certainty, limitations and recommended response fit the evidence, including the "
                    "detector score and any conflicting evidence?"),
]


def short(value, most=2500):  # long enough for a whole passage
    text = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
    return text if len(text) <= most else text[:most] + " …"


def claims_of(events):
    """(claim_id suffix, field, claim text, evidence text, mechanical check) for every agent sentence."""
    finish = events[-1]
    a, g = finish["assessment"], finish["grounding"]
    results = {e["evidence_id"]: e for e in events if e["event"] == "tool_call" and e["status"] == "ok"}
    missing = {(n["field"], n["number"]) for n in numbers_not_in_evidence(a, {k: {"tool": v["tool"], "call_id": v["call_id"], "result": v["result"]} for k, v in results.items()})}

    def numbers_check(field, text):
        found = [w for w, _, _ in numbers_in(text)]
        if not found:
            return "no numbers"
        bad = [w for w in found if (field, w) in missing]
        return f"numbers {', '.join(found)}: " + (f"NOT in any result: {', '.join(bad)}" if bad else "all found in results")

    out = []
    for i, o in enumerate(g["observed_behaviour"], 1):
        evidence = f"{o['feature']} = {o['value']}; benign reference: {o['benign_reference']}; unusual: {o['unusual']} ({o['evidence_id']})"
        out.append((f"O{i}", f"observed_behaviour {i}", o["meaning"], evidence, numbers_check(f"observed_behaviour {i}", o["meaning"])))
    m = g["model_evidence"]
    if m:
        listed = "; ".join(f"{c['feature']} = {c['value']} ({c['contribution']:+})" for c in m["supporting"] + m["opposing"])
        all_contrib = results[m["evidence_id"]]["result"]["contributions"]
        everything = "; ".join(f"{c['feature']} = {c['value']} ({c['contribution']:+})" for c in all_contrib)
        evidence = (f"explained class {m['explained_class']}, {m['output_scale']}; named by the agent: {listed}. "
                    f"All returned: {everything} ({m['evidence_id']})")
        out.append(("M", "model_evidence", m["meaning"], evidence,
                    numbers_check("model_evidence", m["meaning"]) + "; signs of named features checked by the grammar"))
    for i, s in enumerate(g["security_interpretation"], 1):
        out.append((f"C{i}", f"source_citations {i}", s["how_it_relates"],
                    f"{s['passage_id']} ({s['source_title']}): {s['passage']}", numbers_check(f"source_citations {i}", s["how_it_relates"])))
    rests = "; ".join(f"{e} ({results[e]['tool']})" for e in g["justification"]["evidence_ids"] if e in results)
    detector = g["detector"]
    out.append(("J", "justification", a["justification"],
                f"rests on {rests or 'nothing named'}; detector {detector['predicted_class']} {detector['top_score']}"
                if detector else f"rests on {rests or 'nothing named'}", numbers_check("justification", a["justification"])))
    for field in ("alternative_explanations", "limitations"):
        for i, text in enumerate(a[field], 1):
            out.append((f"{field[0].upper()}{i}", f"{field} {i}", text, "(judge against the whole case)",
                        numbers_check(f"{field} {i}", text)))
    out.append(("R", "recommended_response", a["recommended_response"],
                f"policy tier: decision {a['decision']}, severity {a['severity']}, certainty {a['certainty']}",
                numbers_check("recommended_response", a["recommended_response"])))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("label")
    parser.add_argument("cases", nargs="+")
    args = parser.parse_args()
    runs = [json.loads(l) for l in (ROOT / "reports" / "part4" / "runs" / f"{args.label}.jsonl").read_text(encoding="utf-8").splitlines()]
    traces = {r["case_id"]: r["trace"] for r in runs if r["event"] == "investigation"}
    AUDIT.mkdir(parents=True, exist_ok=True)
    md = [f"# Manual audit worksheet: {args.label}", "",
          "For each claim, judge whether the evidence beside it supports it: **supported**, **partly** or "
          "**unsupported**. Write the judgement in `audit_judgements.csv`. The check column is mechanical "
          "(code), not a judgement. Labels are in `eval_cases_private.csv`; look at them only after judging "
          "the claims, when answering the case questions.", ""]
    rows = []
    for case in args.cases:
        events = read_trace(ROOT / traces[case])
        a = events[-1]["assessment"]
        md += [f"## {case}", "", f"Trace: `{traces[case]}`", "",
               f"Decision **{a['decision']}**{' / ' + a['suspected_class'] if a['suspected_class'] else ''}, "
               f"severity {a['severity']}, certainty {a['certainty']}.", "",
               "| Claim | Field | The agent wrote | Evidence | Check (code) |", "|---|---|---|---|---|"]
        for suffix, field, claim, evidence, check in claims_of(events):
            cid = f"{case}-{suffix}"
            md.append(f"| {cid} | {field} | {claim.replace('|', '/')} | {short(evidence).replace('|', '/')} | {check} |")
            rows.append({"claim_id": cid, "case_id": case, "field": field, "claim": claim, "check": check,
                         "judgement": "", "note": ""})
        md += ["", "Case questions (answer with the same three words, in the rows ending `-Q-...`):", ""] + [
            f"- {cid_q}: {q}" for cid_q, q in QUESTIONS] + [""]
        rows += [{"claim_id": f"{case}-Q-{k}", "case_id": case, "field": f"question: {k}", "claim": q,
                  "check": "", "judgement": "", "note": ""} for k, q in QUESTIONS]
    (AUDIT / "audit_worksheet.md").write_text("\n".join(md), encoding="utf-8")
    with open(AUDIT / "audit_judgements.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} rows for {len(args.cases)} cases -> {AUDIT}")


if __name__ == "__main__":
    main()
