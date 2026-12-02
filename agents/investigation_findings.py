"""Incremental, incident-scoped findings projection for the V2 task workflow.

No model dispatch. Evidence remains authoritative in Investigation Store;
normalized batch and assessment records use the existing Audit call journal.
"""
from hashlib import sha256
import json
from typing import Literal

from pydantic import Field, model_validator

from agents.investigation_context import evidence_summary
from agents.investigation_executor import READ_OK
from typing import Annotated

from agents.investigation_plan_schema import Explanation, Label, Reference, StructuredOutput
from agents.investigation_store import encode

FACT_KINDS = {"trigger", "observed", "aggregate"}
ASSESSMENT_TEXT_LIMIT = 300
# Explanations may be clipped; factual statements and questions are never cut,
# because a truncated Vietnamese sentence can change its meaning.
AssessmentExplanation = Explanation(ASSESSMENT_TEXT_LIMIT)
AssessmentText = Annotated[str, Field(min_length=1, max_length=ASSESSMENT_TEXT_LIMIT)]


class FindingAssessment(StructuredOutput):
    statement: AssessmentText
    hypothesis_ids: list[Label] = Field(min_length=1, max_length=4)
    evidence_ids: list[Reference] = Field(min_length=1, max_length=4)


class HypothesisAssessment(StructuredOutput):
    hypothesis_id: Label
    status: Literal["open", "supported", "refuted", "inconclusive"]
    supporting: list[Reference] = Field(max_length=4)
    refuting: list[Reference] = Field(max_length=4)
    rationale: AssessmentExplanation


class TaskAssessment(StructuredOutput):
    task_id: Label
    findings: list[FindingAssessment] = Field(max_length=3)
    hypotheses: list[HypothesisAssessment] = Field(max_length=4)
    open_questions: list[AssessmentText] = Field(max_length=3)
    proposed_outcome: Literal["continue", "completed", "inconclusive"] = "continue"
    outcome_reason: AssessmentExplanation | None = None
    completion_evidence_ids: list[Reference] = Field(default_factory=list, max_length=4)
    replan_reason: AssessmentExplanation | None = None
    replan_evidence_ids: list[Reference] = Field(default_factory=list, max_length=4)

    @model_validator(mode="after")
    def _completion_refs_only_when_completed(self):
        # Completion references mean nothing unless the task is proposed as
        # completed. Ignore stray ones rather than discarding a valid decision;
        # the audited model reply keeps the original output.
        if self.proposed_outcome != "completed" and self.completion_evidence_ids:
            self.completion_evidence_ids = []
        return self


def _key(*parts):
    return sha256(encode(parts).encode("utf-8")).hexdigest()


class FindingsBoard:
    """Construct from the authorized InvestigationInputs backend grant."""

    def __init__(self, inputs):
        self.inputs = inputs
        self.queue = inputs.task_queue()
        tools = inputs.task_tools()
        self.audit, self.incident_id = tools.audit, tools.incident_id

    def _task(self, version, task_id):
        plan = self.queue.snapshot(version)
        if plan is None:
            raise ValueError("Unknown plan version")
        task = next((t for t in plan["tasks"] if t["id"] == task_id), None)
        if task is None:
            raise ValueError("Unknown task in plan version")
        return task

    def _record(self, call_id, kind):
        with self.audit.connect() as db:
            row = db.execute(
                "SELECT args,result FROM calls WHERE incident_id=? AND id=? AND kind=? AND state='completed'",
                (self.incident_id, call_id, kind),
            ).fetchone()
        if row is None or not row["result"]:
            raise ValueError("Completed audit record unavailable in incident")
        return json.loads(row["args"]), json.loads(row["result"])

    def _evidence(self, refs):
        refs = list(dict.fromkeys(refs))
        result = {}
        for i in range(0, len(refs), 12):
            for item in self.inputs.task_evidence(refs[i:i + 12]):
                result[item["evidence_id"]] = item
        if set(result) != set(refs):
            raise ValueError("Evidence references unavailable in incident")
        return result

    def ingest_batch(self, batch_id):
        """Project one completed Phase 4 batch. Replay is idempotent."""
        meta, batch = self._record(batch_id, "task_batch")
        task_id, version = meta["task_id"], meta["plan_version"]
        task = self._task(version, task_id)
        if (batch.get("batch_id"), batch.get("task_id"), batch.get("plan_version")) != (batch_id, task_id, version):
            raise ValueError("Batch metadata mismatch")
        record_id = "findings-batch-" + _key(batch_id)
        previous = self.audit.completed_call(self.incident_id, record_id)
        if previous is not None:
            return previous
        facts, guidance, actions = {}, set(), []
        for action in batch["actions"]:
            if action["task_id"] != task_id or set(action["hypothesis_ids"]) - set(task["hypotheses"]):
                raise ValueError("Batch action outside task scope")
            refs = list(dict.fromkeys(action["evidence_ids"]))
            guides = list(dict.fromkeys(action["guidance_ids"]))
            if set(refs) & set(guides):
                raise ValueError("Fact and guidance reference overlap")
            items = self._evidence(refs + guides)
            for ref in refs:
                if items[ref]["evidence_type"] not in FACT_KINDS:
                    raise ValueError("Guidance cannot be a factual observation")
                facts[ref] = evidence_summary(items[ref])
            for ref in guides:
                if items[ref]["evidence_type"] != "guidance":
                    raise ValueError("Invalid guidance reference")
                guidance.add(ref)
            # Association records provenance only; it is not a support/refute judgment.
            actions.append({k: action.get(k) for k in (
                "action_id", "tool", "hypothesis_ids", "question", "status", "error",
                "observations", "returned_count", "call_id", "fingerprint", "cache_hit", "arguments", "rationale",
            )} | {"evidence_ids": refs, "guidance_ids": guides,
                   "read_usable": action["status"] in READ_OK})
        projection = {"plan_version": version, "task_id": task_id, "batch_id": batch_id,
                      "status": batch["status"], "error": batch.get("error"),
                      "actions": actions, "facts": list(facts.values()),
                      "guidance_ids": sorted(guidance), "metrics": batch.get("metrics", {})}
        return self.audit.call(self.incident_id, record_id, "findings_batch", "findings_board",
                               {"plan_version": version, "task_id": task_id, "batch_id": batch_id},
                               None, lambda: projection)

    def record_assessment(self, version, assessment, *, model_call_id, visible_evidence_ids):
        """Persist a structured assessment supplied by an existing model call.

        The trusted caller provides exactly the evidence IDs actually shown in
        that call. This method validates provenance and structure, not semantic truth.
        """
        value = TaskAssessment.model_validate(assessment)
        task = self._task(version, value.task_id)
        metadata, model = self._record(model_call_id, "model")
        if (metadata.get("plan_version"), metadata.get("task_id")) != (version, value.task_id):
            raise ValueError("Model call is outside the assessment task or plan")
        # Derive the actual visible references from the audited model input, not
        # from the caller's candidate references (which may have been truncated).
        messages = metadata.get("messages", [])
        try:
            packet, = [json.loads(m["content"]) for m in messages if m["role"] == "user"]
            shown = {e["evidence_id"] for e in packet["evidence"] if e["kind"] in FACT_KINDS}
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Audited task evidence context unavailable") from exc
        if packet.get("task", {}).get("id") != value.task_id:
            raise ValueError("Audited context belongs to a different task")
        content = (model.get("message") or {}).get("content", "")
        try:
            raw = json.loads(content)
            audited = TaskAssessment.model_validate(raw.get("assessment", raw))
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError("Model audit does not contain a structured task assessment") from exc
        if audited != value:
            raise ValueError("Assessment differs from the audited model output")
        visible = set(visible_evidence_ids)
        if visible != shown:
            raise ValueError("Visible evidence differs from audited input")
        refs, hypotheses = set(value.completion_evidence_ids), set(task["hypotheses"])
        if value.proposed_outcome != "continue" and not value.outcome_reason:
            raise ValueError("A terminal proposal requires a reason")
        if value.proposed_outcome == "completed" and (not refs or value.open_questions):
            raise ValueError("Completion requires evidence and no unresolved task questions")
        if value.proposed_outcome != "completed" and refs:
            raise ValueError("Completion evidence belongs to a completion proposal only")
        if value.replan_reason is not None:
            if value.proposed_outcome == "continue" or not value.replan_evidence_ids:
                raise ValueError("A strategic replan signal needs a terminal task proposal and factual references")
            refs.update(value.replan_evidence_ids)
        elif value.replan_evidence_ids:
            raise ValueError("Replan references require a replan reason")
        for finding in value.findings:
            if set(finding.hypothesis_ids) - hypotheses:
                raise ValueError("Finding hypothesis outside task")
            refs.update(finding.evidence_ids)
        seen = set()
        for hyp in value.hypotheses:
            if hyp.hypothesis_id not in hypotheses or hyp.hypothesis_id in seen:
                raise ValueError("Unknown or duplicate hypothesis")
            seen.add(hyp.hypothesis_id)
            if set(hyp.supporting) & set(hyp.refuting):
                raise ValueError("Same evidence assigned conflicting roles")
            if (hyp.status == "supported" and not hyp.supporting or
                    hyp.status == "refuted" and not hyp.refuting):
                raise ValueError("Resolved hypothesis requires factual evidence")
            refs.update(hyp.supporting + hyp.refuting)
        if refs - visible:
            raise ValueError("Assessment cites evidence not visible to the model")
        if any(item["evidence_type"] not in FACT_KINDS for item in self._evidence(refs).values()):
            raise ValueError("Guidance cannot support factual findings or hypotheses")
        record_id = "findings-assessment-" + _key(version, value.task_id, model_call_id)
        payload = {"plan_version": version, "model_call_id": model_call_id, **value.model_dump()}
        return self.audit.call(self.incident_id, record_id, "findings_assessment", "findings_board",
                               {"plan_version": version, "task_id": value.task_id}, None, lambda: payload)

    def task_projection(self, version, task_id, *, max_evidence=12):
        """Compact task view from normalized records; no raw logs or model call."""
        if type(max_evidence) is not int or not 1 <= max_evidence <= 12:
            raise ValueError("max_evidence must be between 1 and 12")
        task = self._task(version, task_id)
        with self.audit.connect() as db:
            rows = db.execute("""SELECT kind,result FROM calls WHERE incident_id=? AND state='completed'
                AND kind IN ('findings_batch','findings_assessment')
                AND json_extract(args,'$.plan_version')=? AND json_extract(args,'$.task_id')=?
                ORDER BY started DESC,id DESC""", (self.incident_id, version, task_id)).fetchall()
        facts, actions, guidance, findings, hypotheses = {}, [], set(), {}, {}
        latest_questions, latest_outcome = None, None
        for row in rows:
            item = json.loads(row["result"])
            if row["kind"] == "findings_batch":
                for fact in item["facts"]:
                    facts.setdefault(fact["evidence_id"], fact)
                guidance.update(item["guidance_ids"])
                actions.extend({"batch_id": item["batch_id"], **a} for a in item["actions"])
            else:
                for finding in item["findings"]:
                    key = _key(" ".join(finding["statement"].casefold().split()),
                               sorted(set(finding["hypothesis_ids"])), sorted(set(finding["evidence_ids"])))
                    findings.setdefault(key, {**finding, "model_call_id": item["model_call_id"]})
                for hyp in item["hypotheses"]:
                    hypotheses.setdefault(hyp["hypothesis_id"], {**hyp, "model_call_id": item["model_call_id"]})
                if latest_questions is None:
                    latest_questions = item["open_questions"]
                    latest_outcome = {key: item.get(key) for key in
                                      ("proposed_outcome", "outcome_reason", "completion_evidence_ids", "replan_reason", "replan_evidence_ids", "model_call_id")}
        # Include initial factual origins, not just evidence collected by this task.
        plan = self.queue.snapshot(version)
        origins = list(task["origins"])
        origins.extend(ref for h in plan["triage"]["hypotheses"] if h["id"] in task["hypotheses"] for ref in h["origins"])
        seed = [ref for ref in origins if ref.startswith("EV-")]
        for ref, item in self._evidence(seed).items():
            if item["evidence_type"] in FACT_KINDS:
                facts.setdefault(ref, evidence_summary(item))
        # Prefer cited evidence in the bounded view; retain full data in Audit.
        cited = list(dict.fromkeys(ref for finding in findings.values() for ref in finding["evidence_ids"]))
        cited.extend(ref for h in hypotheses.values() for ref in h["supporting"] + h["refuting"])
        if latest_outcome:
            cited.extend(latest_outcome.get("completion_evidence_ids") or [])
            cited.extend(latest_outcome.get("replan_evidence_ids") or [])
        for ref, item in self._evidence(cited).items():
            if item["evidence_type"] in FACT_KINDS:
                facts.setdefault(ref, evidence_summary(item))
        order = list(dict.fromkeys([*cited, *facts]))
        return {"plan_version": version, "task_id": task_id, "task_status": task["status"],
                "completion_criteria": task["completion_criteria"],
                "evidence": [facts[ref] for ref in order[:max_evidence]],
                "evidence_count": len(facts), "evidence_omitted": max(0, len(facts) - max_evidence),
                "guidance_ids": sorted(guidance), "findings": list(findings.values()),
                "hypotheses": list(hypotheses.values()), "open_questions": latest_questions if latest_questions is not None else [task["question"]],
                "latest_outcome": latest_outcome,
                "recent_actions": actions[:12], "action_count": len(actions)}
