"""Ground the agent's justification in the recorded tool results (Part 3.2).

The agent points at evidence (a traffic value, the explanation, a passage) and says what it means. This module
copies the facts from the recorded results: values, benign references, contributions, the explained class and
output scale, passage sources. So no number in the grounded justification was retyped by the LLM.

It also adds what the agent could leave out: the detector output next to the agent's certainty, and the evidence
that argues against the decision. Finally it lists any number the agent wrote in its own text that no result
contains, for the manual review.
"""
import re

CAUTION = "Contributions describe how the detector reached its score. They do not show what caused the traffic."

NUMBER = re.compile(r"(?<![\w.])(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)(?!\d)(\s*%|\s*(?:million|thousand|billion)\b)?",
                    re.IGNORECASE)
SCALE = {"million": 1e6, "thousand": 1e3, "billion": 1e9}
EVIDENCE_ID = re.compile(r"\bE\d+\b")
TEXT_FIELDS = ("justification", "alternative_explanations", "limitations", "recommended_response")


def reference_problems(assessment, results, require_model_evidence=True):
    """Every reference must name a result of the right tool, and a feature or passage that result contains.
    Used by the harness before it accepts a finish, and by the trace validator afterwards. An assessment the
    harness wrote after a stop interprets nothing, so it need not describe the explanation."""
    problems = []

    def source(evidence_id, tool, where):
        r = results.get(evidence_id)
        if not r or r["tool"] != tool:
            problems.append(f"{where}: {evidence_id} is not a result of {tool} in this investigation")
            return None
        return r["result"]

    for i, o in enumerate(assessment.get("observed_behaviour", []), 1):
        result = source(o["evidence_id"], "inspect_traffic", f"observed_behaviour {i}")
        if result and o["feature"] not in {x["feature"] for x in result["observations"]}:
            problems.append(f"observed_behaviour {i}: {o['feature']} is not shown in {o['evidence_id']}")
    model = assessment.get("model_evidence")
    if model:
        result = source(model["evidence_id"], "explain_prediction", "model_evidence")
        if result:
            sign = {c["feature"]: c["contribution"] for c in result["contributions"]}
            problems += [f"model_evidence: {f} does not support {result['target_class']} in {model['evidence_id']}"
                         for f in model["supporting"] if sign.get(f, 0) <= 0]
            problems += [f"model_evidence: {f} does not oppose {result['target_class']} in {model['evidence_id']}"
                         for f in model["opposing"] if sign.get(f, 0) >= 0]
    elif require_model_evidence and any(r["tool"] == "explain_prediction" for r in results.values()):
        problems.append("model_evidence is missing although the detector's prediction was explained")
    for i, c in enumerate(assessment.get("source_citations", []), 1):
        result = source(c["evidence_id"], "retrieve_knowledge", f"source_citations {i}")
        if result and c["passage_id"] not in {p["passage_id"] for p in result["passages"]}:
            problems.append(f"source_citations {i}: {c['passage_id']} was not returned by {c['evidence_id']}")
    problems += [f"rests_on: {e} is not a result in this investigation"
                 for e in assessment.get("rests_on", []) if e not in results]
    for where, text in agent_texts(assessment):  # IDs named in the agent's own sentences (Part 3.3)
        problems += [f"text of {where}: names {e}, which is not a result in this investigation"
                     for e in mentioned_ids(text) if e not in results]
    return problems


def mentioned_ids(text):
    return list(dict.fromkeys(EVIDENCE_ID.findall(text)))


def latest(results, tool):
    found = [(e, r) for e, r in results.items() if r["tool"] == tool]
    return found[-1] if found else (None, None)


def ground(assessment, results, notes=(), written_by_agent=True):
    """`assessment`: the final assessment as a dict. `results`: {evidence_id: {"tool", "call_id", "result"}}
    for every successful call. `notes`: the texts of the weak or conflicting evidence notes. Numbers are
    checked only in an assessment the agent wrote; the harness's own text quotes errors and limits."""
    detector_id, detector = latest(results, "run_detector")
    out = {"detector": None, "observed_behaviour": [], "model_evidence": None, "security_interpretation": []}
    if detector:
        scores = detector["result"]["class_scores"]
        out["detector"] = {"evidence_id": detector_id, "call_id": detector["call_id"],
                           "predicted_class": detector["result"]["predicted_class"], "top_score": max(scores.values()),
                           "class_scores": scores, "model_id": detector["result"]["model_id"]}

    for item in assessment.get("observed_behaviour", []):
        source = results[item["evidence_id"]]
        seen = next(o for o in source["result"]["observations"] if o["feature"] == item["feature"])
        out["observed_behaviour"].append({
            "evidence_id": item["evidence_id"], "call_id": source["call_id"],
            "record_ids": source["result"]["record_ids"], "feature": item["feature"], "value": seen["value"],
            "benign_reference": seen["benign_reference"], "unusual": seen["unusual"], "meaning": item["meaning"]})

    model = assessment.get("model_evidence")
    if model:
        source = results[model["evidence_id"]]
        explanation = source["result"]
        listed = {c["feature"]: c for c in explanation["contributions"]}
        out["model_evidence"] = {
            "evidence_id": model["evidence_id"], "call_id": source["call_id"],
            "explained_class": explanation["target_class"], "method": explanation["method"],
            "output_scale": explanation["output_scale"], "base_value": explanation["base_value"],
            "target_logit": explanation["target_logit"], "other_features_total": explanation["other_features_total"],
            **{side: [{k: listed[f][k] for k in ("feature", "value", "contribution")} for f in model[side]]
               for side in ("supporting", "opposing")},
            "meaning": model["meaning"], "caution": CAUTION}

    for citation in assessment.get("source_citations", []):
        source = results[citation["evidence_id"]]
        passage = next(p for p in source["result"]["passages"] if p["passage_id"] == citation["passage_id"])
        out["security_interpretation"].append({
            "passage_id": passage["passage_id"], "evidence_id": citation["evidence_id"], "call_id": source["call_id"],
            "source_title": passage["source_title"], "source_reference": passage["source_reference"],
            "passage": passage["text"], "how_it_relates": citation["how_it_relates"]})

    named = list(dict.fromkeys(assessment.get("rests_on", []) + mentioned_ids(assessment["justification"]))) \
        if written_by_agent else []  # the harness lists results it did not interpret
    out["justification"] = {"text": assessment["justification"], "evidence_ids": named,
                            "tools": {e: results[e]["tool"] for e in named if e in results}}
    out["uncertainty"] = {
        "certainty": assessment["certainty"],
        "score_and_certainty": score_and_certainty(out["detector"], assessment["certainty"]),
        "conflicting_evidence": conflicting(assessment, results, out["detector"], notes),
        "alternative_explanations": assessment["alternative_explanations"],
        "limitations": assessment["limitations"]}
    out["numbers_not_in_evidence"] = numbers_not_in_evidence(assessment, results) if written_by_agent else []
    return out


def score_and_certainty(detector, certainty):
    if not detector:
        return f"No detector result. The assessment certainty is {certainty}."
    return (f"The detector score of {detector['top_score']} for {detector['predicted_class']} "
            f"({detector['evidence_id']}) is the classifier's output. The assessment certainty, {certainty}, is the "
            "agent's judgement after weighing all the evidence.")


def conflicting(assessment, results, detector, notes):
    """Evidence that argues against the decision, taken from the results and the harness notes."""
    found = [f"Harness note: {n}" for n in notes]
    decision = assessment["decision"]
    if detector:
        predicted, score = detector["predicted_class"], detector["top_score"]
        if decision == "benign" and predicted != "benign":
            found.append(f"The detector predicts {predicted} with score {score}, but the decision is benign.")
        if decision == "attack" and predicted == "benign":
            found.append(f"The detector predicts benign with score {score}, but the decision is attack.")
        if decision == "attack" and predicted not in ("benign", assessment.get("suspected_class")):
            found.append(f"The detector predicts {predicted}, but the suspected class is {assessment['suspected_class']}.")
    _, explanation = latest(results, "explain_prediction")
    if explanation and decision == "attack":
        target = explanation["result"]["target_class"]
        found += [f"{c['feature']} = {c['value']} opposes {target} (contribution {c['contribution']})"
                  for c in explanation["result"]["contributions"] if c["contribution"] < 0]
    if decision == "benign":
        for evidence_id, r in results.items():
            if r["tool"] == "inspect_traffic":
                found += [f"{o['feature']} = {o['value']} is unusual for benign traffic ({o['benign_reference']}, "
                          f"{evidence_id})" for o in r["result"]["observations"] if o["unusual"]]
    return list(dict.fromkeys(found))


def agent_texts(assessment):
    """Every piece of free text the agent wrote, with where it is."""
    texts = [(f"observed_behaviour {i}", o["meaning"]) for i, o in enumerate(assessment.get("observed_behaviour", []), 1)]
    if assessment.get("model_evidence"):
        texts.append(("model_evidence", assessment["model_evidence"]["meaning"]))
    texts += [(f"source_citations {i}", c["how_it_relates"]) for i, c in enumerate(assessment.get("source_citations", []), 1)]
    for field in TEXT_FIELDS:
        value = assessment.get(field)
        texts += [(f"{field} {i}", v) for i, v in enumerate(value, 1)] if isinstance(value, list) else [(field, value)]
    return texts


def numbers_in(text):
    """(written form, value) for each number. A % sign or a word such as million is applied."""
    found = []
    for match in NUMBER.finditer(text):
        value = float(match[1].replace(",", ""))
        unit = (match[2] or "").strip().lower()
        found.append((match[0].strip(), value * SCALE.get(unit, 1), unit == "%"))
    return found


def evidence_numbers(results):
    numbers = []

    def walk(value):
        if isinstance(value, bool):
            return
        if isinstance(value, (int, float)):
            numbers.append(abs(float(value)))  # text is read without signs, so "-1.01" is compared as 1.01
        elif isinstance(value, str):
            numbers.extend(v for _, v, _ in numbers_in(value))
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)

    for r in results.values():
        walk(r["result"])
    return numbers


def supported(value, written, percent, known):
    """Within 1% of a result value, or within the rounding of the written form. 99.9% may stand for 0.999."""
    decimals = len(written.split(".")[1].rstrip("%").split()[0]) if "." in written else 0
    candidates = [value, value / 100] if percent else [value]
    return any(abs(c - k) <= max(0.01 * abs(k), 0.5 * 10 ** -decimals * (0.01 if c != value else 1))
               for c in candidates for k in known)


def numbers_not_in_evidence(assessment, results):
    known = evidence_numbers(results)
    return [{"field": where, "number": written} for where, text in agent_texts(assessment)
            for written, value, percent in numbers_in(text) if not supported(value, written, percent, known)]
