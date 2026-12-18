"""Part 4.1: score the manual audit once a person has filled in reports/part4/audit/audit_judgements.csv.

Each claim row is judged supported, partly or unsupported against the evidence printed beside it in
audit_worksheet.md. The manual unsupported-claim rate is unsupported / judged claims; a strict rate also counts
"partly" as not supported. Both are given overall, per field and per case. The three case questions are counted
separately and are not claims. Rows left empty are reported as not yet judged and left out of every rate.

Writes reports/part4/scores/audit.json.
Usage: python src/score_audit.py
"""
import csv
import json
from collections import Counter, defaultdict

from config import ROOT

AUDIT = ROOT / "reports" / "part4" / "audit"
WORDS = ("supported", "partly", "unsupported")


def field_group(field):
    return field.split(" ")[0] if not field.startswith("question") else field


def rates(counter):
    judged = sum(counter[w] for w in WORDS)
    return {"judged": judged, **{w: counter[w] for w in WORDS},
            "unsupported_rate": round(counter["unsupported"] / judged, 3) if judged else None,
            "strict_unsupported_rate": round((counter["unsupported"] + counter["partly"]) / judged, 3) if judged else None}


def main():
    with open(AUDIT / "audit_judgements.csv", encoding="utf-8-sig") as f:  # Excel saves CSV with a BOM
        rows = list(csv.DictReader(f))
    bad = [r["claim_id"] for r in rows if r["judgement"].strip() and r["judgement"].strip().lower() not in WORDS]
    if bad:
        raise SystemExit(f"judgement must be one of {WORDS}; check rows: {', '.join(bad)}")
    claims = [r for r in rows if not r["field"].startswith("question")]
    questions = [r for r in rows if r["field"].startswith("question")]
    j = lambda r: r["judgement"].strip().lower()  # noqa: E731
    overall = Counter(j(r) for r in claims)
    by_field, by_case = defaultdict(Counter), defaultdict(Counter)
    for r in claims:
        by_field[field_group(r["field"])][j(r)] += 1
        by_case[r["case_id"]][j(r)] += 1
    by_question = defaultdict(Counter)
    for r in questions:
        by_question[r["field"].removeprefix("question: ")][j(r)] += 1
    out = {
        "claims": len(claims), "not_yet_judged": sum(not j(r) for r in claims),
        "overall": rates(overall),
        "by_field": {k: rates(v) for k, v in by_field.items()},
        "by_case": {k: rates(v) for k, v in by_case.items()},
        "case_questions": {k: {w: v[w] for w in WORDS} | {"not_yet_answered": v[""]} for k, v in by_question.items()},
        "unsupported_claims": [{"claim_id": r["claim_id"], "claim": r["claim"], "note": r["note"]}
                               for r in claims if j(r) == "unsupported"],
    }
    (ROOT / "reports" / "part4" / "scores" / "audit.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "by_case"}, indent=1))


if __name__ == "__main__":
    main()
