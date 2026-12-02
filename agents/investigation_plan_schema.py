"""Structured outputs and reference validation for V2 planning."""
import unicodedata
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError


class StructuredOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


def clip_explanation(value, limit):
    """Last-resort shortening of an over-long explanation.

    Used only for free-text explanations (why a tool was chosen, why a
    hypothesis has its status), so verbose prose never discards an otherwise
    valid decision. Decision fields (tools, arguments, IDs, statuses) and
    factual statements stay strictly validated; the unclipped model reply
    remains in the audited model call.
    """
    if not isinstance(value, str):
        return value
    text = value.strip()
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:") + "…"


def Explanation(limit):
    return Annotated[str, BeforeValidator(lambda value: clip_explanation(value, limit)),
                     Field(min_length=1, max_length=limit)]


Label = Annotated[str, Field(min_length=1, max_length=16)]
Text = Annotated[str, Field(min_length=1, max_length=180)]
Reference = Annotated[str, Field(min_length=1, max_length=128)]
Origins = Annotated[list[Reference], Field(min_length=1, max_length=4)]
HypothesisRefs = Annotated[list[Label], Field(min_length=1, max_length=4)]


class Observation(StructuredOutput):
    value: Text
    origin: Reference


class InitialHypothesis(StructuredOutput):
    id: Label
    explanation: Text
    kind: Literal["malicious", "benign", "uncertain"]
    origins: Origins


class KnowledgeGap(StructuredOutput):
    id: Label
    question: Text
    hypotheses: HypothesisRefs


class LogRead(StructuredOutput):
    tool: Reference
    question: Text


class KnowledgeLookup(StructuredOutput):
    tool: Literal["search_knowledge"]
    question: Text
    corpus: Literal["mitre", "cve", "playbooks"]


class TriageResult(StructuredOutput):
    facts: list[Observation] = Field(min_length=1, max_length=4)
    entities: list[Observation] = Field(max_length=6)
    hypotheses: list[InitialHypothesis] = Field(min_length=1, max_length=4)
    gaps: list[KnowledgeGap] = Field(min_length=1, max_length=4)
    queries: list[KnowledgeLookup | LogRead] = Field(max_length=2)


class InvestigationTask(StructuredOutput):
    id: Label
    objective: Text
    question: Text
    gap: Label
    hypotheses: HypothesisRefs
    rationale: Text
    origins: Origins
    required_evidence: list[Text] = Field(min_length=1, max_length=3)
    candidate_sources: list[Reference] = Field(max_length=4)
    priority: Literal["high", "medium", "low"]
    dependencies: list[Label] = Field(max_length=4)
    completion_criteria: Text


class InvestigationPlan(StructuredOutput):
    objective: Text
    tasks: list[InvestigationTask] = Field(min_length=1, max_length=4)
    limitations: list[Text] = Field(max_length=4)


class RevisedInvestigationPlan(InvestigationPlan):
    """Phase 6 preserves terminal tasks while allowing a small number of new tasks."""
    tasks: list[InvestigationTask] = Field(min_length=1, max_length=8)


def unique_ids(items):
    ids = {item.id for item in items}
    if len(ids) != len(items):
        raise ValueError("Duplicate output IDs")
    return ids


def validate_triage(result, factual_refs, allowed_queries):
    hypotheses = unique_ids(result.hypotheses)
    gaps = unique_ids(result.gaps)
    if hypotheses & gaps or (hypotheses | gaps) & factual_refs:
        raise ValueError("Use distinct hypothesis, gap and evidence IDs")
    if any(item.origin not in factual_refs for item in result.facts + result.entities):
        raise ValueError("Facts and entities require a visible factual reference")
    if any(set(item.origins) - factual_refs for item in result.hypotheses):
        raise ValueError("Unknown factual reference in hypothesis")
    if any(set(gap.hypotheses) - hypotheses for gap in result.gaps):
        raise ValueError("Unknown hypothesis in knowledge gap")
    if any(query.tool not in allowed_queries for query in result.queries):
        raise ValueError("Requested preliminary capability is outside grant or budget")
    if any(isinstance(query, LogRead) and query.tool == "search_knowledge" for query in result.queries):
        raise ValueError("search_knowledge requires a corpus")


class PlanValidationError(ValueError):
    def __init__(self, issues):
        self.issues = issues
        super().__init__(issues[0]["message"])


def schema_issues(error):
    return [{"code": item["type"], "path": list(item["loc"]), "message": item["msg"]}
            for item in error.errors(include_url=False, include_context=False, include_input=False)]


def validate_plan(plan, triage, factual_refs, sources, *, remaining_tools=None, known_sources=None, revised=False):
    """Validate the draft and return the initial block reason for each deferred task."""
    try:
        plan = (RevisedInvestigationPlan if revised else InvestigationPlan).model_validate(plan)
    except ValidationError as exc:
        raise PlanValidationError(schema_issues(exc)) from exc
    issues = []

    def issue(code, message, task=None, field=None, **details):
        data = {"code": code, "message": message, **details}
        if task is not None:
            data.update(task_id=task.id, field=field)
        issues.append(data)

    ids = {task.id for task in plan.tasks}
    if len(ids) != len(plan.tasks):
        issue("duplicate_task_id", "Duplicate task IDs")
    hypotheses = {item.id for item in triage.hypotheses}
    gaps = {item.id: set(item.hypotheses) for item in triage.gaps}
    origins = hypotheses | gaps.keys() | factual_refs
    if ids & origins:
        issue("task_id_collision", "Task IDs overlap with origin IDs")
    dependencies = {}
    signatures = {}
    source_status = sources if isinstance(sources, dict) else dict.fromkeys(sources, "observed")
    known_sources = set(source_status) if known_sources is None else known_sources
    blocked = {}
    for task in plan.tasks:
        if set(task.hypotheses) - hypotheses:
            issue("unknown_hypothesis", "Unknown task hypothesis", task, "hypotheses")
        if set(task.origins) - origins:
            issue("unknown_origin", "Unknown task origin", task, "origins")
        if task.gap not in gaps:
            issue("unknown_gap", "Unknown task knowledge gap", task, "gap")
        elif set(task.hypotheses) - gaps[task.gap]:
            # Repair feedback can drop the message, so name the permitted IDs.
            issue("gap_hypothesis_mismatch", "Task hypotheses must match its linked gap", task, "hypotheses",
                  allowed=sorted(gaps[task.gap]))
        unknown = set(task.candidate_sources) - known_sources
        denied = set(task.candidate_sources) - source_status.keys() - unknown
        if unknown:
            issue("unknown_source", "Unknown data source", task, "candidate_sources", sources=sorted(unknown))
        if denied:
            issue("source_not_permitted", "Data source outside the current grant", task, "candidate_sources",
                  sources=sorted(denied))
        if not any(source_status.get(name) in {"observed", "retained_alert"} for name in task.candidate_sources):
            blocked[task.id] = "no_observed_source"
        missing = set(task.dependencies) - ids
        if missing or len(set(task.dependencies)) != len(task.dependencies):
            issue("invalid_dependency", "Unknown or duplicate task dependency", task, "dependencies")
        dependencies[task.id] = set(task.dependencies)

        signature = (_normalized(task.question), frozenset(map(_normalized, task.required_evidence)),
                     frozenset(task.candidate_sources))
        if signature in signatures:
            issue("duplicate_task", "Another task asks for the same evidence", task, "question",
                  duplicate_of=signatures[signature])
        else:
            signatures[signature] = task.id
    if issues:
        raise PlanValidationError(issues)

    completed = set()
    while dependencies:
        ready = {key for key, required in dependencies.items() if required <= completed}
        if not ready:
            issue("dependency_cycle", "Task dependency cycle", task_ids=sorted(dependencies))
            raise PlanValidationError(issues)
        for key in sorted(ready):
            if key not in blocked and dependencies[key] & blocked.keys():
                blocked[key] = "dependency_blocked"
            del dependencies[key]
        completed.update(ready)
    runnable = len(plan.tasks) - len(blocked)
    if remaining_tools is not None and runnable > remaining_tools:
        issue("tool_budget", "Each runnable task requires at least one remaining tool call",
              required=runnable, available=remaining_tools)
        raise PlanValidationError(issues)
    return blocked


def _normalized(value):
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split()).rstrip(" .?!")


def transport_schema(model):
    # Ollama's grammar handles structural constraints. Pydantic checks text lengths locally.
    def clean(value):
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items()
                    if key not in {"minLength", "maxLength", "title", "default"}}
        if isinstance(value, list):
            return [clean(item) for item in value]
        return value

    return clean(model.model_json_schema())
