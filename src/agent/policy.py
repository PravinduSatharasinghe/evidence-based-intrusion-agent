"""Severity definitions and the response policy (Part 3.3).

The agent chooses the severity and writes its own recommended steps. The response tier comes from this table,
from the decision, severity and certainty alone, so that how far a response may go is fixed in advance and does
not depend on the LLM's wording. The system prompt quotes the same text, so the agent is told the rules it is
held to.
"""
import re

SEVERITY = {
    "low": "probing or a single failed attempt, with no sign of effect on the target",
    "medium": "an attempt that could degrade a service or gain access if it continued or succeeded",
    "high": "evidence in this flow that the attack is affecting availability or has gained access",
}

# (tier, what it allows). Keyed by decision, then certainty, then severity; None means any.
TIERS = {
    "no_action": "Close the alert and keep routine monitoring. No containment.",
    "human_review": "An analyst reviews the case before any action. No automatic containment.",
    "review_then_contain": "An analyst confirms the finding before containment; monitor the source meanwhile.",
    "monitor": "Monitor and investigate the source. No containment yet.",
    "contain": "Contain the source in proportion to the attack (for example rate-limit or block it) once its scope "
               "is confirmed.",
    "contain_and_escalate": "Contain the source now and escalate to the incident response team.",
}

CONTAINMENT = re.compile(r"\b(block\w*|isolat\w*|quarantin\w*|rate[- ]?limit\w*|shut\w* down|disconnect\w*|"
                         r"blacklist\w*|null[- ]?rout\w*|drop (?:the |its |all )?(?:traffic|packets|flows?))\b",
                         re.IGNORECASE)
WITHOUT_CONTAINMENT = {"no_action", "human_review", "monitor"}


def response_tier(decision, severity, certainty):
    if decision == "benign":
        return "no_action"
    if decision != "attack":
        return "human_review"
    if certainty != "high":
        return "review_then_contain"
    return {"low": "monitor", "medium": "contain", "high": "contain_and_escalate"}[severity]


def beyond_tier(tier, recommended_response):
    """Containment steps the agent suggests although the tier allows none. For review; the tier governs."""
    if tier not in WITHOUT_CONTAINMENT:
        return []
    return sorted({m.group(0).lower() for m in CONTAINMENT.finditer(recommended_response)})


def prompt_text():
    severity = "; ".join(f"{k} = {v}" for k, v in SEVERITY.items())
    return (f"- severity (attack only): {severity}. Benign is none; insufficient_evidence is undetermined.\n"
            "- recommended_response: concrete steps that fit this policy: benign, no action; insufficient_evidence,"
            " analyst review and no containment; attack with medium certainty, analyst review before containment;"
            " attack with high certainty, monitor (low severity), contain (medium) or contain and escalate (high).")
