"""The agent loop: the LLM chooses each step, the harness checks, executes and limits it.

The LLM and the tools are passed in, so this module depends on neither. Every LLM call,
tool call, rejection and note is passed to an optional recorder as it happens (Part 3.1).
"""
import hashlib
import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Annotated, Callable, Literal, Optional, Protocol, Union, get_args

from pydantic import Field, TypeAdapter, ValidationError, create_model

from .prompts import opening_message, system_prompt
from .grounding import ground, reference_problems
from .schemas import (ASSESSMENTS, TOOL_SPECS, DetectorClass, ExplainPredictionInput, FinalAssessment,
                      InspectTrafficInput, ModelEvidence, ObservedBehaviour, RetrieveKnowledgeInput, SourceCitation,
                      Strict)

FINISH = "finish"
LOW_TOP_SCORE = 0.95    # on validation data: flags 2.8% of cases, including 15 of 16 detector errors
UNUSUAL_IF_BENIGN = 2   # on validation data: flags 6% of benign predictions


@dataclass(frozen=True)
class Limits:
    max_tool_calls: int = 8           # four required tools plus up to four follow-ups or retries
    max_llm_calls: int = 14
    max_total_tokens: int = 40_000    # prompt + completion, summed over all LLM calls
    max_reply_tokens: int = 1900      # the longest valid finish reply fits even at 2 characters per token
    max_seconds: float = 900
    tool_timeout_s: float = 30
    max_attempts_per_call: int = 2    # one retry for a failing call
    max_rejected_replies: int = 4     # malformed, invalid, repeated or premature actions
    # Part 4.2: the lean configuration lowers these two; the baseline keeps the values used up to Part 3.3.
    max_reason_chars: int = 200       # the "reason" written with every step
    max_passages: int = 3             # top_k offered for retrieve_knowledge


@dataclass
class LLMReply:
    text: str
    prompt_tokens: int
    completion_tokens: int
    cached_prompt_tokens: Optional[int] = None  # prompt tokens the server reused from its cache, if it says


class LLM(Protocol):
    def complete(self, messages: list[dict], schema: dict, max_tokens: int, timeout_s: float) -> LLMReply: ...


@dataclass
class Step:
    """One tool call the agent attempted, whether or not it ran."""
    call_id: str
    tool: str
    arguments: dict
    reason: str
    status: Literal["ok", "failed"]
    duration_s: float
    evidence_id: Optional[str] = None
    result: Optional[dict] = None
    error: Optional[str] = None


@dataclass
class Issue:
    """Weak or conflicting evidence that needs a follow-up call or an insufficient-evidence decision."""
    kind: str
    message: str
    raised_after: int  # number of steps taken when it was raised


@dataclass
class State:
    investigation_id: str
    case_id: str
    messages: list[dict]
    steps: list[Step] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    rejections: list[str] = field(default_factory=list)
    unavailable: set[str] = field(default_factory=set)
    llm_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    last_prompt_tokens: int = 0
    elapsed_s: float = 0.0
    offered: list[str] = field(default_factory=list)  # actions the LLM was offered for its latest reply
    llm_call_id: Optional[str] = None                 # the latest LLM call, to link tool calls to it

    @property
    def total_tokens(self):
        return self.prompt_tokens + self.completion_tokens

    def succeeded(self, tool=None):
        return [s for s in self.steps if s.status == "ok" and tool in (None, s.tool)]

    def results(self):
        """{evidence_id: {"tool", "call_id", "result"}} for every successful call, as in the trace."""
        return {s.evidence_id: {"tool": s.tool, "call_id": s.call_id, "result": s.result} for s in self.succeeded()}

    def missing_tools(self):
        return [name for name in TOOL_SPECS if not self.succeeded(name)]

    def open_issues(self):
        """Issues raised and not yet followed by an extra successful call to a tool already used."""
        def followed_up(issue):
            return any(step.status == "ok" and any(p.status == "ok" and p.tool == step.tool for p in self.steps[:i])
                       for i, step in enumerate(self.steps) if i >= issue.raised_after)
        return [issue for issue in self.issues if not followed_up(issue)]


@dataclass
class Investigation:
    status: Literal["completed", "incomplete"]
    stop_reason: str
    assessment: FinalAssessment
    assessment_source: Literal["agent", "harness"]
    state: State
    grounding: Optional[dict] = None  # the assessment with the facts attached from the results (Part 3.2)


class Rejected(Exception):
    """The reply cannot be acted on. The message is sent back to the agent."""


def one_of(models, key):
    models = tuple(models)
    return models[0] if len(models) == 1 else Annotated[Union[models], Field(discriminator=key)]


def action_schema(inputs, assessments=ASSESSMENTS, reason_chars=200):
    """Valid replies: one branch per tool in `inputs` (name: input model), plus finish with one of `assessments`
    (decision: assessment model). No assessments means the agent cannot finish yet."""
    reason = (str, Field(min_length=3, max_length=reason_chars))
    branches = [create_model(f"Use_{name}", __base__=Strict, reason=reason, action=(Literal[name], ...),
                             arguments=(model, ...)) for name, model in inputs.items()]
    if assessments:
        branches.append(create_model("Finish", __base__=Strict, reason=reason, action=(Literal[FINISH], ...),
                                     arguments=(one_of(assessments.values(), "decision"), ...)))
    return TypeAdapter(one_of(branches, "action"))


def names(values, most):
    """A field holding up to `most` of the given strings, or an empty list if there are none."""
    values = tuple(values)
    return (list[Literal[values]], Field(max_length=most)) if values else (list[str], Field(max_length=0))


def citable(state, decisions):
    """Assessment types that can point only at what this investigation returned: features shown in each
    inspect_traffic result, features with the right sign in each explanation, passages from each search.

    Only offered to the LLM. Without it, small models invented IDs, and one looped inside a free-text ID
    until the reply ran out of tokens. _check_finish and the trace validator check the same rules."""
    inspections, explanations, searches = (state.succeeded(t) for t in
                                           ("inspect_traffic", "explain_prediction", "retrieve_knowledge"))
    if not inspections:  # nothing was observed, so only insufficient_evidence is possible
        decisions = ("insufficient_evidence",)
    if not state.succeeded():
        return {d: ASSESSMENTS[d] for d in decisions}

    observed = one_of([create_model(
        f"Observed{s.evidence_id}", __base__=ObservedBehaviour, evidence_id=(Literal[s.evidence_id], ...),
        feature=(Literal[tuple(o["feature"] for o in s.result["observations"])], ...)) for s in inspections],
        "evidence_id") if inspections else ObservedBehaviour
    model = (one_of([create_model(
        f"Model{s.evidence_id}", __base__=ModelEvidence, evidence_id=(Literal[s.evidence_id], ...),
        supporting=names((c["feature"] for c in s.result["contributions"] if c["contribution"] > 0), 3),
        opposing=names((c["feature"] for c in s.result["contributions"] if c["contribution"] < 0), 2))
        for s in explanations], "evidence_id"), ...) if explanations else (None, None)
    citation = one_of([create_model(
        f"Citation{s.evidence_id}", __base__=SourceCitation, evidence_id=(Literal[s.evidence_id], ...),
        passage_id=(Literal[tuple(p["passage_id"] for p in s.result["passages"])], ...)) for s in searches],
        "evidence_id") if searches else SourceCitation
    evidence = tuple(s.evidence_id for s in state.succeeded())
    return {d: create_model(
        f"{ASSESSMENTS[d].__name__}InThisCase", __base__=ASSESSMENTS[d], model_evidence=model,
        rests_on=(list[Literal[evidence]], Field(min_length=0 if d == "insufficient_evidence" else 1, max_length=4)),
        observed_behaviour=(list[observed], Field(min_length=0 if d == "insufficient_evidence" else 1,
                                                  max_length=3 if inspections else 0)),
        source_citations=(list[citation], Field(max_length=2 if searches else 0)))
        for d in decisions}


def run_with_timeout(function, arguments, timeout_s):
    """Python cannot kill a thread: a timed-out tool is abandoned and its late result is ignored."""
    box = {}

    def target():
        try:
            box["result"] = function(**arguments)
        except Exception as error:  # any tool fault becomes a recorded failure
            box["error"] = f"{type(error).__name__}: {error}"

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout_s)
    if thread.is_alive():
        return None, f"TimeoutError: no result within {timeout_s:g} s"
    return box.get("result"), box.get("error")


def short_errors(error):
    return "; ".join(f"{'.'.join(map(str, e['loc'])) or 'reply'}: {e['msg']}" for e in error.errors()[:3])


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def result_hash(result):
    """SHA-256 of the result as canonical JSON, so a later change to a recorded result can be detected."""
    return hashlib.sha256(json.dumps(result, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Harness:
    def __init__(self, llm: LLM, tools: dict[str, Callable], case_exists: Callable[[str], bool], limits=Limits(),
                 recorder: Optional[Callable[[dict], None]] = None, environment: Optional[dict] = None):
        """`recorder` receives each trace event as it happens (Part 3.1). `environment` describes the model,
        data and code in use, and goes into the first event."""
        if set(tools) != set(TOOL_SPECS):
            raise ValueError(f"tools must be exactly {sorted(TOOL_SPECS)}, got {sorted(tools)}")
        self.llm, self.tools, self.case_exists, self.limits = llm, tools, case_exists, limits
        self.recorder, self.environment = recorder, environment or {}

    def _record(self, state, event, **fields):
        if self.recorder:
            self.recorder({"investigation_id": state.investigation_id, "event": event, "time": now(), **fields})

    def investigate(self, case_id) -> Investigation:
        if not self.case_exists(case_id):
            raise ValueError(f"unknown case: {case_id!r}")  # nothing is spent on an invalid request
        state = State(f"INV-{uuid.uuid4().hex[:12]}", case_id, [
            {"role": "system", "content": system_prompt()},
            {"role": "user", "content": opening_message(case_id, self.limits)}])
        self._record(state, "investigation_started", case_id=case_id, limits=asdict(self.limits),
                     required_tools=list(TOOL_SPECS), environment=self.environment,
                     system_prompt=state.messages[0]["content"], opening_message=state.messages[1]["content"])
        started = time.monotonic()
        told_to_finish = False
        while True:
            state.elapsed_s = time.monotonic() - started
            stop = self._exhausted(state)
            if stop:
                return self._end(state, self._harness_assessment(state, stop))
            finish_only = self._nearly_exhausted(state)
            if finish_only and not told_to_finish:
                told_to_finish = True
                note = f"BUDGET: {finish_only}. No more tool calls. Finish now with the evidence you have."
                if state.open_issues():
                    note += " Evidence is still weak or conflicting, so the decision must be insufficient_evidence."
                state.messages[-1]["content"] += "\n" + note
                self._record(state, "harness_note", text=note)
            usable = [] if finish_only else [n for n in TOOL_SPECS if n not in state.unavailable]
            reply_type = action_schema({n: TOOL_SPECS[n].input_model for n in usable})
            try:
                reply = self._ask(state, self._offer(state, usable, finish_only, limits=self.limits), started)
            except Exception as error:
                state.elapsed_s = time.monotonic() - started
                return self._end(state, self._harness_assessment(
                    state, f"LLM unavailable: {type(error).__name__}: {error}"))
            state.messages.append({"role": "assistant", "content": reply.text})
            try:
                action = self._parse(reply.text, reply_type)
                if action.arguments.model_dump().get("case_id", case_id) != case_id:
                    raise Rejected(f"case_id must be {case_id}")
                if action.action == FINISH:
                    self._check_finish(state, action.arguments, finish_only)
                    state.elapsed_s = time.monotonic() - started
                    missing = state.missing_tools()
                    return self._end(state, Investigation(
                        "incomplete" if missing else "completed",
                        f"no successful result from: {', '.join(missing)}" if missing else "agent finished",
                        action.arguments, "agent", state))
                observation = self._execute(state, action)
            except Rejected as rejection:
                state.rejections.append(str(rejection))
                observation = f"REJECTED: {rejection}"
                self._record(state, "reply_rejected", llm_call_id=state.llm_call_id, reason=str(rejection))
            state.messages.append({"role": "user", "content": observation})
            self._record(state, "message_to_agent", text=observation)

    def _end(self, state, investigation):
        investigation.grounding = ground(investigation.assessment.model_dump(), state.results(),
                                         [issue.message for issue in state.issues],
                                         investigation.assessment_source == "agent")
        self._record(state, "investigation_finished", case_id=state.case_id, status=investigation.status,
                     stop_reason=investigation.stop_reason, assessment_source=investigation.assessment_source,
                     assessment=investigation.assessment.model_dump(), grounding=investigation.grounding,
                     totals={"elapsed_s": round(state.elapsed_s, 2), "tool_calls": len(state.steps),
                             "llm_calls": state.llm_calls, "prompt_tokens": state.prompt_tokens,
                             "completion_tokens": state.completion_tokens, "rejected_replies": len(state.rejections)})
        return investigation

    # --- LLM ---------------------------------------------------------------

    @staticmethod
    def _offer(state, usable, finish_only, limits):
        """Offer the LLM only replies that would not be refused. The checks on its reply stay in place regardless."""
        inputs = {n: TOOL_SPECS[n].input_model for n in usable}
        if state.succeeded("run_detector"):
            inputs.pop("run_detector", None)  # it has no other arguments, so a second call adds nothing
        if "inspect_traffic" in inputs:
            seen = {s.arguments["focus"] for s in state.succeeded("inspect_traffic")}
            left = [f for f in get_args(InspectTrafficInput.model_fields["focus"].annotation) if f not in seen]
            if left:
                inputs["inspect_traffic"] = create_model("InspectTrafficUnseen", __base__=InspectTrafficInput,
                                                         focus=(Literal[tuple(left)], ...))
            else:
                del inputs["inspect_traffic"]
        if "explain_prediction" in inputs:
            seen = {s.result["target_class"] for s in state.succeeded("explain_prediction")}
            left = [c for c in get_args(DetectorClass) if c not in seen]
            if not seen:  # the prediction itself is explained first
                inputs["explain_prediction"] = create_model("ExplainPredictedClass", __base__=ExplainPredictionInput,
                                                            target_class=(None, ...))
            elif left:
                inputs["explain_prediction"] = create_model("ExplainAnotherClass", __base__=ExplainPredictionInput,
                                                            target_class=(Literal[tuple(left)], ...))
            else:
                del inputs["explain_prediction"]
        if "retrieve_knowledge" in inputs and limits.max_passages < 3:
            inputs["retrieve_knowledge"] = create_model(
                "RetrieveFewer", __base__=RetrieveKnowledgeInput,
                top_k=(int, Field(min(2, limits.max_passages), ge=1, le=limits.max_passages)))
        missing = [n for n in state.missing_tools() if n in usable]
        if missing and not finish_only:
            if limits.max_tool_calls - len(state.steps) <= len(missing):
                inputs = {n: inputs[n] for n in missing}  # the calls left are just enough for the required tools
            state.offered = list(inputs)
            return action_schema(inputs, {}, limits.max_reason_chars)
        decisions = ("insufficient_evidence",) if state.open_issues() else tuple(ASSESSMENTS)
        state.offered = [*inputs, *(f"{FINISH}:{d}" for d in decisions)]
        return action_schema(inputs, citable(state, decisions), limits.max_reason_chars)

    def _ask(self, state, reply_type, started):
        """One retry if the LLM server fails. Both attempts count towards the call limit."""
        schema = reply_type.json_schema()
        for attempt in (1, 2):
            state.llm_calls += 1
            state.llm_call_id = f"LLM-{uuid.uuid4().hex[:8]}"
            remaining = max(1.0, self.limits.max_seconds - (time.monotonic() - started))
            stamp, begun = now(), time.monotonic()
            try:
                reply = self.llm.complete(state.messages, schema, self.limits.max_reply_tokens, remaining)
            except Exception as error:
                self._record(state, "llm_call", llm_call_id=state.llm_call_id, started=stamp, attempt=attempt,
                             status="failed", duration_s=round(time.monotonic() - begun, 3), offered=state.offered,
                             error=f"{type(error).__name__}: {error}")
                if attempt == 2 or state.llm_calls >= self.limits.max_llm_calls:
                    raise
                continue
            self._record(state, "llm_call", llm_call_id=state.llm_call_id, started=stamp, attempt=attempt,
                         status="ok", duration_s=round(time.monotonic() - begun, 3), offered=state.offered,
                         prompt_tokens=reply.prompt_tokens, completion_tokens=reply.completion_tokens,
                         prompt_tokens_from_cache=reply.cached_prompt_tokens, reply=reply.text)
            break
        state.prompt_tokens += reply.prompt_tokens
        state.completion_tokens += reply.completion_tokens
        state.last_prompt_tokens = reply.prompt_tokens + reply.completion_tokens
        return reply

    @staticmethod
    def _parse(text, reply_type):
        try:
            return reply_type.validate_json(text)
        except ValidationError as error:
            raise Rejected(f"invalid reply, nothing was executed. {short_errors(error)}") from None

    # --- Tools -------------------------------------------------------------

    def _execute(self, state, action):
        name, arguments = action.action, action.arguments.model_dump()
        same = [s for s in state.steps if s.tool == name and s.arguments == arguments]
        done = next((s for s in same if s.status == "ok"), None)
        if done:
            raise Rejected(f"this call already succeeded; its result is {done.evidence_id}")
        if len(same) >= self.limits.max_attempts_per_call:
            raise Rejected(f"this call failed {len(same)} times; change the arguments or use another tool")

        stamp, begun = now(), time.monotonic()
        raw, error = run_with_timeout(self.tools[name], arguments, self.limits.tool_timeout_s)
        result = None
        if error is None:
            try:
                result = TOOL_SPECS[name].output_model.model_validate(raw).model_dump()
            except ValidationError as bad:
                error = f"tool returned an invalid result: {short_errors(bad)}"
        step = Step(f"CALL-{uuid.uuid4().hex[:8]}", name, arguments, action.reason,
                    "failed" if error else "ok", round(time.monotonic() - begun, 4), result=result, error=error)
        state.steps.append(step)
        if not error:
            step.evidence_id = f"E{len(state.succeeded())}"
        # Tool results are never cached: every call runs the tool. The fields say so explicitly.
        self._record(state, "tool_call", call_id=step.call_id, llm_call_id=state.llm_call_id, tool=name,
                     arguments=arguments, reason=action.reason, started=stamp, duration_s=step.duration_s,
                     status=step.status, evidence_id=step.evidence_id, result=result,
                     result_sha256=result_hash(result) if result is not None else None, error=error,
                     cached=False, origin="executed")
        if error:
            failures = sum(s.tool == name and s.status == "failed" for s in state.steps)
            if failures >= self.limits.max_attempts_per_call and not state.succeeded(name):
                state.unavailable.add(name)
                return (f"FAILED {name}: {error}. This tool is now unavailable. Do not cite it; "
                        "state the missing evidence as a limitation.")
            return f"FAILED {name}: {error}. You may retry once."

        message = f"RESULT {step.evidence_id} from {name}: {json.dumps(result, separators=(',', ':'))}"
        for issue in self._new_issues(state):
            state.issues.append(issue)
            message += f"\nNOTE ({issue.kind}): {issue.message}"
            self._record(state, "evidence_note", after_call_id=step.call_id, kind=issue.kind, text=issue.message)
        missing = [n for n in state.missing_tools() if n not in state.unavailable]
        message += f"\nTool calls left: {self.limits.max_tool_calls - len(state.steps)}."
        if missing:
            message += f" Still required before you can finish: {', '.join(missing)}."
        elif state.open_issues():
            message += " Make one more call that could settle the NOTE, or finish with insufficient_evidence."
        else:
            message += " Every tool has a result. Finish now, unless one named question is still open."
        return message

    @staticmethod
    def _new_issues(state):
        detector, traffic = state.succeeded("run_detector"), state.succeeded("inspect_traffic")
        found = []
        if detector:
            predicted = detector[-1].result["predicted_class"]
            top = max(detector[-1].result["class_scores"].values())
            if top < LOW_TOP_SCORE:
                found.append(("weak_evidence", f"the top detector score is only {top:.2f}."))
            if traffic:
                unusual = traffic[-1].result["unusual_count"]
                if predicted != "benign" and unusual == 0:
                    found.append(("conflict", 
                                  f"the detector says {predicted}, but no single value is unusual for benign traffic. "
                                  "It judges the combination of values, so check which ones support that class."))
                if predicted == "benign" and unusual >= UNUSUAL_IF_BENIGN:
                    found.append(("conflict", f"the detector says benign, but {unusual} values are unusual for benign traffic."))
        known = {issue.message for issue in state.issues}
        return [Issue(kind, message, len(state.steps)) for kind, message in found if message not in known]

    # --- Finishing ---------------------------------------------------------

    @staticmethod
    def _check_finish(state, assessment, finish_only):
        missing = [n for n in state.missing_tools() if n not in state.unavailable]
        if missing and not finish_only:
            raise Rejected(f"cannot finish yet; required tools without a result: {', '.join(missing)}")
        problems = reference_problems(assessment.model_dump(), state.results())
        if problems:
            raise Rejected("; ".join(problems[:3]))
        issues = state.open_issues()
        if issues and assessment.decision != "insufficient_evidence":
            options = "" if finish_only else "make one more call that could settle it, or "
            raise Rejected(f"unsettled evidence ({' '.join(i.message for i in issues)}): {options}"
                           "decide insufficient_evidence")

    def _next_call_cost(self, state):
        """Worst case for the next LLM call. New text is estimated at three characters per token."""
        tail = []
        for message in reversed(state.messages):
            if message["role"] == "assistant":
                break
            tail.append(message)
        return (state.last_prompt_tokens + sum(len(m["content"]) for m in tail) // 3
                + self.limits.max_reply_tokens)

    def _exhausted(self, state):
        limits = self.limits
        if state.elapsed_s >= limits.max_seconds:
            return "time limit reached"
        if state.llm_calls >= limits.max_llm_calls:
            return "LLM call limit reached"
        if len(state.rejections) >= limits.max_rejected_replies:
            return "too many rejected replies"
        if state.total_tokens + self._next_call_cost(state) > limits.max_total_tokens:
            return "token limit reached"
        return None

    def _nearly_exhausted(self, state):
        """Keep enough budget for the agent to conclude in its own words."""
        limits = self.limits
        if len(state.steps) >= limits.max_tool_calls:
            return "tool call limit reached"
        if state.llm_calls >= limits.max_llm_calls - 2:
            return "LLM call limit almost reached"
        if state.elapsed_s >= 0.75 * limits.max_seconds:
            return "time limit almost reached"
        if state.total_tokens + 3 * self._next_call_cost(state) > limits.max_total_tokens:
            return "token limit almost reached"
        return None

    @staticmethod
    def _harness_assessment(state, reason):
        """The agent could not conclude. Say so plainly; never guess a class."""
        done = ", ".join(f"{s.evidence_id} {s.tool}" for s in state.succeeded()) or "none"
        assessment = FinalAssessment(
            case_id=state.case_id, decision="insufficient_evidence", severity="undetermined", certainty="low",
            justification=(f"The investigation stopped before the agent reached a conclusion ({reason}). "
                           f"Results before the stop: {done}.")[:400],
            observed_behaviour=[], model_evidence=None, source_citations=[], rests_on=[],
            alternative_explanations=["Not assessed: the investigation did not finish."],
            limitations=["Written by the harness, not the agent. The collected evidence was not interpreted."],
            recommended_response="Rerun the investigation or send the case to a human analyst.")
        return Investigation("incomplete", reason, assessment, "harness", state)
