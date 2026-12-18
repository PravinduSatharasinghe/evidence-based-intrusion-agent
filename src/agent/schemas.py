"""Input, output and final-assessment schemas, and the description of each tool.

This module says what a tool accepts and returns. The working functions are in
tools.py and are registered with the harness by name.
"""
from typing import Annotated, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, create_model, field_validator, model_validator

DetectorClass = Literal["benign", "bruteforce", "dos", "web"]
CaseId = Field(pattern=r"^FLOW-[0-9]{5}$", description="The case under investigation, e.g. FLOW-01234")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- Tool inputs and outputs -------------------------------------------------

class InspectTrafficInput(Strict):
    case_id: str = CaseId
    focus: Literal["overview", "volume", "timing", "connection", "http"] = Field(
        "overview", description="Which group of fields to return")


class Observation(Strict):
    feature: str
    value: float | int | str
    benign_reference: str = Field(description="Typical benign range or share for this field")
    unusual: bool


class InspectTrafficOutput(Strict):
    record_ids: list[str] = Field(min_length=1)
    focus: str
    observations: list[Observation] = Field(min_length=1)
    unusual_count: int = Field(ge=0, description="Unusual values over all fields, whatever the focus")


class RunDetectorInput(Strict):
    case_id: str = CaseId


class RunDetectorOutput(Strict):
    predicted_class: DetectorClass
    class_scores: dict[DetectorClass, float]
    model_id: str


class ExplainPredictionInput(Strict):
    case_id: str = CaseId
    target_class: Optional[DetectorClass] = Field(None, description="Class to explain; null means the predicted class")
    top_k: int = Field(5, ge=3, le=10)


class Contribution(Strict):
    feature: str
    value: float | int | str
    contribution: float = Field(description="Positive supports the target class, negative opposes it")
    effect: str = Field(description="The sign in words, e.g. supports dos")


class ExplainPredictionOutput(Strict):
    target_class: DetectorClass
    method: str
    output_scale: str
    base_value: float = Field(description="Target logit for an average training flow")
    target_logit: float = Field(description="base_value + listed contributions + other_features_total")
    contributions: list[Contribution] = Field(min_length=1)
    other_features_total: float


class RetrieveKnowledgeInput(Strict):
    query: str = Field(min_length=3, max_length=100)
    top_k: int = Field(2, ge=1, le=3)


class Passage(Strict):
    passage_id: str
    text: str
    source_title: str
    source_reference: str = Field(description="URL or bibliographic record")
    relevance: float = Field(description="BM25 search score; a ranking aid, not a probability")


class RetrieveKnowledgeOutput(Strict):
    passages: list[Passage] = Field(min_length=1)


class ToolSpec(BaseModel):
    name: str
    description: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]


TOOL_SPECS = {spec.name: spec for spec in [
    ToolSpec(
        name="inspect_traffic",
        description="Return the recorded values of the flow and compare them with a benign reference. "
                    "Use a specific focus to look closer at one group of fields.",
        input_model=InspectTrafficInput, output_model=InspectTrafficOutput),
    ToolSpec(
        name="run_detector",
        description="Run the trained intrusion detector on the flow. Returns the predicted class and a score "
                    "for each class. Its classes are benign; bruteforce, a password-guessing attack; dos, a "
                    "denial-of-service attack; and web, a web application attack such as SQL injection, XSS or "
                    "directory brute forcing. Every class except benign is an attack.",
        input_model=RunDetectorInput, output_model=RunDetectorOutput),
    ToolSpec(
        name="explain_prediction",
        description="Return the features that pushed the detector towards or away from a class. "
                    "The first call explains the predicted class; set target_class later to examine a competing one.",
        input_model=ExplainPredictionInput, output_model=ExplainPredictionOutput),
    ToolSpec(
        name="retrieve_knowledge",
        description="Search local security guidance and papers. Query with 2 to 6 keywords for the behaviour seen in the flow, not a sentence.",
        input_model=RetrieveKnowledgeInput, output_model=RetrieveKnowledgeOutput),
]}


# --- Final assessment --------------------------------------------------------

# The agent points at evidence (a result and a feature or passage) and says what it means. It does not copy
# values: grounding.py attaches the exact values, benign references, contributions and sources afterwards.

Note = Annotated[str, Field(min_length=10, max_length=150)]
ShortText = Annotated[str, Field(min_length=10, max_length=200)]


class ObservedBehaviour(Strict):
    """Observed behaviour: one value from an inspect_traffic result."""
    evidence_id: str = Field(description="An inspect_traffic result, e.g. E1")
    feature: str = Field(max_length=40, description="A feature shown in that result")
    meaning: Note = Field(description="What this value shows, compared with benign traffic")


class ModelEvidence(Strict):
    """Model evidence: which features pushed the detector towards or away from the explained class."""
    evidence_id: str = Field(description="An explain_prediction result")
    supporting: list[str] = Field(max_length=3, description="Features with a positive contribution")
    opposing: list[str] = Field(max_length=2, description="Features with a negative contribution")
    meaning: Note = Field(description="What this says about the detector's decision; not the cause of the traffic")


class SourceCitation(Strict):
    """Security interpretation: one passage and how the flow's behaviour relates to it."""
    passage_id: str = Field(pattern=r"^[A-Za-z0-9.]+(-[A-Za-z0-9.]+)*-P[0-9]+$", max_length=40,
                            description="e.g. T1046-P1")
    evidence_id: str = Field(description="The retrieve_knowledge result that returned the passage")
    # Part 3.2 runs: under the name "link", Granite wrote the source URL here, even after being refused and even
    # when the grammar forbade "/", mangling the address instead. Hence the name, and three layers:
    # - the pattern keeps an address out of the reply grammar. llama.cpp applies a pattern to the raw characters
    #   without JSON escaping, so quotes, backslashes and control characters are excluded too, or the string can end
    #   early and break the reply. The length is inside the pattern because llama.cpp then ignores maxLength;
    # - the validator refuses text that is not a sentence.
    how_it_relates: str = Field(min_length=10, max_length=200, pattern=r'^[^/:%"\\\n\r\t]{10,200}$',
                                description="One sentence in words: how the behaviour seen in this flow matches or "
                                            "differs from the mechanism in the passage")

    @field_validator("how_it_relates")
    @classmethod
    def words_not_address(cls, text):
        if "www." in text or len(text.split()) < 3:
            raise ValueError("say in words how this flow relates to the passage; the source address is attached "
                             "automatically")
        return text


class FinalAssessment(Strict):
    # The model writes fields in this order: the evidence and the justification come before the decision, so
    # the decision follows from them instead of the text being written to fit a decision.
    # The length limits keep the longest possible assessment inside Limits.max_reply_tokens (see the tests).
    case_id: str = CaseId
    observed_behaviour: list[ObservedBehaviour] = Field(max_length=3)
    model_evidence: Optional[ModelEvidence] = None
    source_citations: list[SourceCitation] = Field(max_length=2)
    # Part 3.3: asked in the prompt to name evidence IDs in its justification, Granite named none in 3 of 3 runs,
    # so the link is a field, limited by the reply grammar to this investigation's results.
    rests_on: list[str] = Field(max_length=4, description="The evidence IDs the decision rests on, e.g. E1, E2")
    justification: str = Field(min_length=20, max_length=400)
    decision: Literal["benign", "attack", "insufficient_evidence"]
    suspected_class: Optional[Literal["bruteforce", "dos", "web", "other"]] = Field(
        None, description="Required for attack, null for benign. 'other' = an attack the detector does not know")
    severity: Literal["none", "low", "medium", "high", "undetermined"]
    certainty: Literal["low", "medium", "high"] = Field(
        description="Certainty of this assessment after weighing all evidence; not the detector score")
    alternative_explanations: list[ShortText] = Field(min_length=1, max_length=2)
    limitations: list[ShortText] = Field(min_length=1, max_length=2)
    recommended_response: str = Field(min_length=10, max_length=200)

    @model_validator(mode="after")
    def decision_is_consistent(self):
        if self.decision != "insufficient_evidence" and not self.observed_behaviour:
            raise ValueError("a benign or attack decision needs at least one observed value")
        if self.decision != "insufficient_evidence" and not self.rests_on:
            raise ValueError("a benign or attack decision must say which evidence it rests on")
        if self.decision != "insufficient_evidence" and self.certainty == "low":
            raise ValueError("with low certainty the decision must be insufficient_evidence")
        if self.decision == "attack" and (self.suspected_class is None or self.severity in ("none", "undetermined")):
            raise ValueError("an attack decision needs suspected_class and a severity of low, medium or high")
        if self.decision == "benign" and (self.suspected_class is not None or self.severity != "none"):
            raise ValueError("a benign decision needs suspected_class null and severity none")
        if self.decision == "insufficient_evidence" and self.severity != "undetermined":
            raise ValueError("an insufficient_evidence decision has severity undetermined")
        return self


# The same rules written as types, so that the reply grammar cannot produce a contradictory assessment.
ASSESSMENTS = {
    "benign": create_model(
        "BenignAssessment", __base__=FinalAssessment, decision=(Literal["benign"], ...), suspected_class=(None, ...),
        severity=(Literal["none"], ...), certainty=(Literal["medium", "high"], ...),
        observed_behaviour=(list[ObservedBehaviour], Field(min_length=1, max_length=3)),
        rests_on=(list[str], Field(min_length=1, max_length=4))),
    "attack": create_model(
        "AttackAssessment", __base__=FinalAssessment, decision=(Literal["attack"], ...),
        suspected_class=(Literal["bruteforce", "dos", "web", "other"], ...),
        severity=(Literal["low", "medium", "high"], ...), certainty=(Literal["medium", "high"], ...),
        observed_behaviour=(list[ObservedBehaviour], Field(min_length=1, max_length=3)),
        rests_on=(list[str], Field(min_length=1, max_length=4))),
    # Part 3.3: severity rates the impact of an attack. Without a decision there is nothing to rate.
    "insufficient_evidence": create_model(
        "InsufficientEvidenceAssessment", __base__=FinalAssessment, decision=(Literal["insufficient_evidence"], ...),
        severity=(Literal["undetermined"], ...)),
}