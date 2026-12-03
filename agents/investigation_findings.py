"""Incremental, incident-scoped findings projection for the V2 task workflow.

No model dispatch. Evidence remains authoritative in Investigation Store;
normalized batch and assessment records use the existing Audit call journal.
"""
from hashlib import sha256
import json
from typing import Annotated, Literal

from pydantic import Field

from agents.investigation_context import evidence_summary
from agents.investigation_executor import READ_OK, TaskDecision
from agents.investigation_evidence_rank import compact_fact, condensed_aggregate
from agents.investigation_mitre import reference_ids
from agents.investigation_plan_schema import Label, Reference, StructuredOutput, Text
from agents.investigation_store import encode

FACT_KINDS = {"trigger", "observed", "aggregate"}
AnalysisText = Annotated[str, Field(min_length=1, max_length=360)]


class FindingAssessment(StructuredOutput):
    statement: AnalysisText
    hypothesis_ids: list[Label] = Field(min_length=1, max_length=4)
    evidence_ids: list[Reference] = Field(min_length=1, max_length=4)


class HypothesisAssessment(StructuredOutput):
    hypothesis_id: Label
    status: Literal["open", "supported", "refuted", "inconclusive"]
    supporting: list[Reference] = Field(max_length=4)
    refuting: list[Reference] = Field(max_length=4)
    rationale: AnalysisText


class TechniqueAssessment(StructuredOutput):
    technique_id: Reference
    status: Literal["candidate", "supported", "refuted", "inconclusive"]
    supporting: list[Reference] = Field(default_factory=list, max_length=4)
    refuting: list[Reference] = Field(default_factory=list, max_length=4)
    rationale: str = Field(min_length=1, max_length=360)
    analytic_refs: list[Reference] = Field(default_factory=list, max_length=3)
    missing_observables: list[AnalysisText] = Field(default_factory=list, max_length=3)


class ResultAnalysis(StructuredOutput):
    batch_id: Reference
    action_id: Label
    interpretation: str = Field(min_length=1, max_length=600)
    page_id: Reference | None = None  # None only for pre-split audit records.
    evidence_ids: list[Reference] = Field(default_factory=list, max_length=12)
    guidance_ids: list[Reference] = Field(default_factory=list, max_length=3)
    limitations: list[AnalysisText] = Field(default_factory=list, max_length=2)


class TaskAssessment(StructuredOutput):
    task_id: Label
    findings: list[FindingAssessment] = Field(default_factory=list, max_length=3)
    hypotheses: list[HypothesisAssessment] = Field(default_factory=list, max_length=4)
    open_questions: list[AnalysisText] = Field(default_factory=list, max_length=3)
    mitre_assessments: list[TechniqueAssessment] = Field(default_factory=list, max_length=3)
    result_analysis: list[ResultAnalysis] = Field(default_factory=list, max_length=3)
    resolved_questions: list[AnalysisText] = Field(default_factory=list, max_length=3)


def decode_task_assessment(content, packet):
    """Restore transport metadata from the audited input, never model findings."""
    raw = json.loads(content)
    raw = raw.get('assessment', raw) if isinstance(raw, dict) else raw
    if packet.get('assessment_format') == 'compact':
        if not isinstance(raw, dict):
            raise ValueError('Expected an assessment object')
        pages = packet['pending_results']
        results = raw.get('result_analysis')
        if len(pages) != 1 or not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
            raise ValueError('Analyze the supplied result page')
        result = dict(results[0])
        page = pages[0]
        for key in ('batch_id', 'action_id', 'page_id', 'evidence_ids', 'guidance_ids'):
            if key in result and result[key] != page[key]:
                raise ValueError('Result metadata differs from the supplied page')
            result[key] = page[key]
        raw = {**raw, 'result_analysis': [result]}
    return TaskAssessment.model_validate(raw)


class InvestigationDecision(TaskDecision):
    task_id: Label
    proposed_outcome: Literal["continue", "completed", "inconclusive"] = "continue"
    outcome_reason: Text | None = None
    completion_evidence_ids: list[Reference] = Field(default_factory=list, max_length=4)
    replan_reason: Text | None = None
    replan_evidence_ids: list[Reference] = Field(default_factory=list, max_length=4)


def _key(*parts):
    return sha256(encode(parts).encode("utf-8")).hexdigest()


def result_page_id(result, units):
    """Bind an acknowledgement to the actual supplied content, not just EV IDs."""
    return "page-" + _key(result['batch_id'], result['action_id'],
                         {k: result.get(k) for k in ('tool', 'arguments', 'status', 'error', 'observations', 'returned_count')}, units)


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

    def _history(self, version, task_id):
        versions = self.queue.task_versions(version, task_id)
        if not versions:
            raise ValueError("Unknown task history")
        marks = ",".join("?" for _ in versions)
        # A crash may occur after task_batch is journaled but before ingest_batch.
        # Recover that projection even after the old task lease has expired.
        with self.audit.connect() as db:
            missing = db.execute(f"""SELECT raw.id FROM calls raw WHERE raw.incident_id=?
                AND raw.kind='task_batch' AND raw.state='completed'
                AND json_extract(raw.args,'$.plan_version') IN ({marks})
                AND json_extract(raw.args,'$.task_id')=? AND NOT EXISTS (
                    SELECT 1 FROM calls normalized WHERE normalized.incident_id=raw.incident_id
                    AND normalized.kind='findings_batch' AND normalized.state='completed'
                    AND json_extract(normalized.args,'$.batch_id')=raw.id)
                ORDER BY raw.started,raw.id""", (self.incident_id, *versions, task_id)).fetchall()
        for row in missing:
            self.ingest_batch(row[0])
        with self.audit.connect() as db:
            return db.execute(f"""SELECT kind,result FROM calls WHERE incident_id=? AND state='completed'
                AND kind IN ('findings_batch','findings_assessment','investigation_decision')
                AND json_extract(args,'$.plan_version') IN ({marks}) AND json_extract(args,'$.task_id')=?
                ORDER BY started DESC,id DESC""", (self.incident_id, *versions, task_id)).fetchall()

    def pending_results(self, version, task_id):
        """Derive the durable analysis ledger, including empty/error/reference results.

        Each acknowledgement covers only the evidence page actually shown to AI.
        Legacy assessments without result_analysis never acknowledge a batch.
        """
        rows = self._history(version, task_id)
        acknowledgements = {}
        consumed_units = set()
        for row in rows:
            if row["kind"] == "findings_assessment":
                saved = json.loads(row["result"])
                consumed_units.update(saved.get('analyzed_units', []))
                for result in saved.get("result_analysis", []):
                    if result.get('page_id'):
                        continue
                    key = (result["batch_id"], result["action_id"])
                    facts, guides = acknowledgements.setdefault(key, (set(), set()))
                    facts.update(result["evidence_ids"])
                    guides.update(result.get("guidance_ids", []))
        pending = []
        for row in reversed(rows):
            if row["kind"] != "findings_batch":
                continue
            batch = json.loads(row["result"])
            for action in batch["actions"]:
                key = (batch['batch_id'], action['action_id'])
                if 'result_units' in action:
                    old_facts, old_guides = acknowledgements.get(key,(set(),set()))
                    def legacy_acknowledged(unit):
                        if 'evidence' in unit:
                            return unit['evidence']['evidence_id'] in old_facts
                        if 'guidance' in unit:
                            return unit['guidance']['guidance_id'] in old_guides
                        return key in acknowledgements
                    units = [u for u in action['result_units'] if u['unit_id'] not in consumed_units and not legacy_acknowledged(u)]
                    if units:
                        pending.append({**action, 'batch_id': batch['batch_id'], 'result_units': units,
                            'evidence_ids': [u['evidence']['evidence_id'] for u in units if 'evidence' in u],
                            'guidance_ids': [u['guidance']['guidance_id'] for u in units if 'guidance' in u]})
                    continue
                facts, guides = acknowledgements.get(key, (set(), set()))
                remaining = [r for r in action["evidence_ids"] if r not in facts]
                reference = [r for r in action["guidance_ids"] if r not in guides]
                if key not in acknowledgements or remaining or reference:
                    # Old batches have no immutable content units. Snapshot the
                    # retained dossier once per supplied page for compatibility.
                    items = self._evidence(remaining + reference)
                    units = [u for u in self._result_units(batch['batch_id'], action, items, remaining, reference)
                             if u['unit_id'] not in consumed_units]
                    if not units:
                        continue
                    pending.append({**action, "batch_id": batch["batch_id"], 'result_units': units,
                                    "evidence_ids": [u['evidence']['evidence_id'] for u in units if 'evidence' in u],
                                    "guidance_ids": [u['guidance']['guidance_id'] for u in units if 'guidance' in u]})
        return pending

    @staticmethod
    def _result_units(batch_id, action, items, facts, guides):
        units = []
        for ref in facts:
            # Aggregates replace their raw sample only when the tool explicitly
            # returned a factual aggregate; do not fabricate a summary here.
            item = items[ref]
            units.append({'evidence': condensed_aggregate(item) or compact_fact(item, preserve=True)})
        for ref in guides:
            units.append({'guidance': {'guidance_id': ref, 'text': items[ref]['data'].get('text', ''),
                                      'use': 'reference only'}})
        if not units:
            units = [{'result_metadata': {k: action.get(k) for k in
                      ('tool', 'arguments', 'status', 'error', 'returned_count', 'observations')}}]
        return [{'unit_id': _key(batch_id, action['action_id'], u), **u} for u in units]

    def pending_incident(self):
        plan = self.queue.snapshot()
        return [{"task_id": task["id"], "batch_id": result["batch_id"], "action_id": result["action_id"],
                 "remaining_evidence_count": len(result["evidence_ids"]),
                 "remaining_guidance_count": len(result["guidance_ids"])}
                for task in (plan or {}).get("tasks", [])
                for result in self.pending_results(plan["plan_version"], task["id"])]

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
            result_refs = refs
            observations = dict(action.get('observations') or {})
            aggregate = observations.get('aggregate_evidence_id')
            if aggregate in items and items[aggregate]['evidence_type']=='aggregate':
                result_refs = [aggregate]
                observations = {k:v for k,v in observations.items() if k not in {'summary','authentication_summary'}}
                observations['assessment_basis'] = 'Returned aggregate; sample rows are not individually assessed.'
                observations['sample_rows_in_result'] = len(refs)-1
            # Association records provenance only; it is not a support/refute judgment.
            actions.append({k: action.get(k) for k in (
                "action_id", "tool", "hypothesis_ids", "question", "status", "error",
                "observations", "returned_count", "call_id", "fingerprint", "cache_hit", "arguments", "rationale",
            )} | {"evidence_ids": result_refs, "guidance_ids": guides, 'observations': observations,
                   "read_usable": action["status"] in READ_OK,
                   'result_units': self._result_units(batch_id, action, items, result_refs, guides)})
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
            audited = decode_task_assessment(content, packet)
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError("Model audit does not contain a structured task assessment") from exc
        if audited != value:
            raise ValueError("Assessment differs from the audited model output")
        visible = set(visible_evidence_ids)
        if visible != shown:
            raise ValueError("Visible evidence differs from audited input")
        record_id = "findings-assessment-" + _key(version, value.task_id, model_call_id)
        previous = self.audit.completed_call(self.incident_id, record_id)
        if previous is not None:
            return previous
        offered = {(r["batch_id"], r["action_id"]): r for r in packet.get("pending_results", [])}
        pending = {(r["batch_id"], r["action_id"]): r for r in self.pending_results(version, value.task_id)}
        analyzed, analyzed_units = set(), []
        for result in value.result_analysis:
            key = (result.batch_id, result.action_id)
            if key not in offered or key not in pending or key in analyzed:
                raise ValueError("Result analysis must identify a distinct pending result shown to AI")
            page, actual = offered[key], pending[key]
            units = [u for u in actual['result_units'] if u['unit_id'] in page.get('unit_ids', [])]
            if (not units or len(units) != len(set(page.get('unit_ids', [])))
                    or result.page_id != page.get('page_id')
                    or result.page_id != result_page_id(actual, units)):
                raise ValueError('Assessment page does not match pending content')
            shown_facts = {e['evidence_id']: e for e in packet.get('evidence', [])}
            shown_guides = {g['guidance_id']: g for g in packet.get('guidance', [])}
            for unit in units:
                if 'evidence' in unit and shown_facts.get(unit['evidence']['evidence_id']) != unit['evidence']:
                    raise ValueError('Material result content was not supplied intact')
                if 'guidance' in unit and shown_guides.get(unit['guidance']['guidance_id']) != unit['guidance']:
                    raise ValueError('Reference page content was not supplied intact')
            if any(page.get(k) != actual.get(k) for k in
                   ('tool', 'arguments', 'status', 'error', 'returned_count', 'observations')):
                raise ValueError('Result metadata differs from pending query')
            if (set(result.evidence_ids) != set(page["evidence_ids"])
                    or set(result.guidance_ids) != set(page.get("guidance_ids", []))
                    or len(result.evidence_ids) != len(set(result.evidence_ids))
                    or len(result.guidance_ids) != len(set(result.guidance_ids))):
                raise ValueError("Result analysis must acknowledge the exact supplied evidence page")
            if (set(result.evidence_ids) - visible or set(result.evidence_ids) - set(actual["evidence_ids"])
                    or set(result.guidance_ids) - {g["guidance_id"] for g in packet.get("guidance", [])}
                    or set(result.guidance_ids) - set(actual["guidance_ids"])):
                raise ValueError("Result analysis cites unseen or already consumed result data")
            analyzed.add(key)
            analyzed_units.extend(u['unit_id'] for u in units)
        if analyzed != offered.keys():
            raise ValueError("Analyze each supplied tool result before deciding the next action")
        refs, hypotheses = set(), set(task["hypotheses"])
        refs.update(ref for result in value.result_analysis for ref in result.evidence_ids)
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
        techniques = {t["id"] for t in packet.get("mitre_context", {}).get("techniques", [])}
        analytics = {t["id"]: {d["analytic"] for d in t.get("detections", [])}
                     for t in packet.get("mitre_context", {}).get("techniques", [])}
        seen_techniques = set()
        for technique in value.mitre_assessments:
            if technique.technique_id not in techniques or technique.technique_id in seen_techniques:
                raise ValueError("Unknown, hidden or duplicate MITRE technique")
            seen_techniques.add(technique.technique_id)
            allowed = analytics[technique.technique_id]
            if (set(technique.analytic_refs) - allowed
                    or len(technique.analytic_refs) != len(set(technique.analytic_refs))):
                raise ValueError("Technique assessment refers to a hidden Detection Analytic")
            if set(technique.supporting) & set(technique.refuting):
                raise ValueError("Same MITRE evidence assigned conflicting roles")
            if (technique.status == "supported" and not technique.supporting or
                    technique.status == "refuted" and not technique.refuting):
                raise ValueError("Resolved technique requires factual evidence")
            refs.update(technique.supporting + technique.refuting)
        if refs - visible:
            raise ValueError("Assessment cites evidence not visible to the model")
        if any(item["evidence_type"] not in FACT_KINDS for item in self._evidence(refs).values()):
            raise ValueError("Guidance cannot support factual findings or hypotheses")
        for technique in value.mitre_assessments:
            decisive = (technique.supporting if technique.status == "supported" else
                        technique.refuting if technique.status == "refuted" else [])
            if decisive and not any(e["evidence_type"] in {"observed", "aggregate"}
                                    for e in self._evidence(decisive).values()):
                raise ValueError("Technique resolution requires observations beyond the triggering mapping")
        payload = {"plan_version": version, "model_call_id": model_call_id, **value.model_dump(),
                   'analyzed_units': analyzed_units}
        return self.audit.call(self.incident_id, record_id, "findings_assessment", "findings_board",
                               {"plan_version": version, "task_id": value.task_id}, None, lambda: payload)

    def record_decision(self, version, decision, *, model_call_id, batch_id, claim_token):
        """Persist orchestration separately. Never changes an accepted assessment."""
        value = InvestigationDecision.model_validate(decision)
        task = self._task(version, value.task_id)
        record_id = 'investigation-decision-' + _key(version, value.task_id, model_call_id)
        previous = self.audit.completed_call(self.incident_id, record_id)
        if previous is not None:
            return previous
        metadata, model = self._record(model_call_id, 'model')
        if (metadata.get('plan_version'), metadata.get('task_id')) != (version, value.task_id):
            raise ValueError('Decision model belongs to another task')
        packet, = [json.loads(m['content']) for m in metadata['messages'] if m['role'] == 'user']
        if InvestigationDecision.model_validate_json(model['message']['content']) != value:
            raise ValueError('Decision differs from audited output')
        if self.pending_results(version, value.task_id):
            raise ValueError('Pending assessment blocks Decision')
        value.waves(task)
        terminal = value.proposed_outcome != 'continue'
        if terminal and (value.actions or not value.outcome_reason):
            raise ValueError('Terminal decision requires a reason and no actions')
        if not terminal and (not value.actions or not packet.get('collection_allowed')):
            raise ValueError('Continue requires a feasible action and collection budget')
        refs = set(value.completion_evidence_ids + value.replan_evidence_ids)
        # Completion can mean a hypothesis was refuted. It is not an incident verdict.
        if value.proposed_outcome == 'completed' and (not value.completion_evidence_ids
                or packet.get('knowledge', {}).get('open_questions')):
            raise ValueError('Completion needs factual references and resolved task questions')
        if value.proposed_outcome != 'completed' and value.completion_evidence_ids:
            raise ValueError('Completion references require completed')
        if value.replan_reason and (not terminal or not value.replan_evidence_ids):
            raise ValueError('Plan extension needs a terminal decision and factual lead')
        if value.replan_evidence_ids and not value.replan_reason:
            raise ValueError('Replan references require a reason')
        shown = set(packet.get('allowed_factual_evidence_ids', []))
        # Accepted knowledge has audited citations even when raw logs are omitted
        # from Decision. These are marked prior interpretations, not new facts.
        knowledge = packet.get('knowledge', {})
        for f in knowledge.get('findings', []):
            shown.update(f['evidence_ids'])
        for h in knowledge.get('hypotheses', []):
            shown.update(h['supporting'] + h['refuting'])
        for t in knowledge.get('mitre_assessments', []):
            shown.update(t['supporting'] + t['refuting'])
        if refs - shown or any(e['evidence_type'] not in FACT_KINDS for e in self._evidence(refs).values()):
            raise ValueError('Decision cites unavailable factual references')
        payload = {'plan_version': version, 'model_call_id': model_call_id,
                   'execution_batch_id': batch_id, 'claim_token': claim_token, **value.model_dump()}
        return self.audit.call(self.incident_id, record_id, 'investigation_decision', 'findings_board',
            {'plan_version': version, 'task_id': value.task_id}, None, lambda: payload)

    def task_projection(self, version, task_id, *, max_evidence=12):
        """Compact task view from normalized records; no raw logs or model call."""
        if type(max_evidence) is not int or not 1 <= max_evidence <= 12:
            raise ValueError("max_evidence must be between 1 and 12")
        task = self._task(version, task_id)
        rows = self._history(version, task_id)
        facts, actions, guidance, findings, hypotheses, mitre = {}, [], set(), {}, {}, {}
        latest_questions, latest_outcome = None, None
        resolved_questions, analyses = [], []
        for row in rows:
            item = json.loads(row["result"])
            if row['kind'] == 'investigation_decision':
                if latest_outcome is None:
                    latest_outcome = item
                continue
            if row["kind"] == "findings_batch":
                for fact in item["facts"]:
                    facts.setdefault(fact["evidence_id"], fact)
                guidance.update(item["guidance_ids"])
                actions.extend({"batch_id": item["batch_id"], **a} for a in item["actions"])
            else:
                resolved_questions.extend(item.get("resolved_questions", []))
                analyses.extend(item.get("result_analysis", []))
                for finding in item["findings"]:
                    key = _key(" ".join(finding["statement"].casefold().split()),
                               sorted(set(finding["hypothesis_ids"])), sorted(set(finding["evidence_ids"])))
                    findings.setdefault(key, {**finding, "model_call_id": item["model_call_id"]})
                for hyp in item["hypotheses"]:
                    hypotheses.setdefault(hyp["hypothesis_id"], {**hyp, "model_call_id": item["model_call_id"]})
                for technique in item.get("mitre_assessments", []):
                    mitre.setdefault(technique["technique_id"], {**technique, "model_call_id": item["model_call_id"]})
                if latest_questions is None:
                    latest_questions = item["open_questions"]
                if latest_outcome is None and 'proposed_outcome' in item:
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
        cited.extend(ref for t in mitre.values() for ref in t["supporting"] + t["refuting"])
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
                "mitre_assessments": list(mitre.values()),
                "resolved_questions": [q for q in dict.fromkeys(resolved_questions)
                                       if q.casefold().strip() not in {s.casefold().strip() for s in (latest_questions or [])}],
                "result_analysis": analyses[:6],
                "data_limits": list(dict.fromkeys(s for r in analyses for s in r.get('limitations', []))),
                "pending_results": self.pending_results(version, task_id),
                "latest_outcome": latest_outcome,
                "recent_actions": actions[:12], "action_count": len(actions)}

    def mitre_projection(self):
        """Rebuild incident MITRE state from durable knowledge, plans and AI assessments.

        Conflicting task judgments remain inconclusive; a refutation is scoped to
        the investigated hypothesis, not proof that a technique is absent everywhere.
        """
        context = self.inputs.prepare_mitre_context()
        techniques = {t["id"]: {"technique_id": t["id"], "origin": "alert_mapping",
                                "status": "candidate", "assessments": []}
                      for t in context.get("techniques", [])}
        plan = self.queue.snapshot()
        if plan:
            for item in [*plan["triage"]["hypotheses"], *plan["tasks"]]:
                refs = set(item.get("mitre_refs", []))
                for t in context.get("techniques", []):
                    if refs & reference_ids({"techniques": [t]}):
                        techniques[t["id"]].setdefault("plan_refs", set()).update(refs & reference_ids({"techniques": [t]}))
        with self.audit.connect() as db:
            rows = db.execute("""SELECT result FROM calls WHERE incident_id=? AND state='completed'
                AND kind='findings_assessment' ORDER BY started DESC,id DESC""", (self.incident_id,)).fetchall()
        seen = set()
        for row in rows:
            item = json.loads(row[0])
            for assessment in item.get("mitre_assessments", []):
                tid = assessment["technique_id"]
                key = (item["task_id"], tid)
                if tid not in techniques or key in seen:
                    continue
                seen.add(key)
                techniques[tid]["assessments"].append({**assessment, "task_id": item["task_id"],
                    "plan_version": item["plan_version"], "model_call_id": item["model_call_id"]})
        for technique in techniques.values():
            technique["plan_refs"] = sorted(technique.get("plan_refs", []))
            statuses = {a["status"] for a in technique["assessments"]}
            if statuses:
                technique["status"] = next(iter(statuses)) if len(statuses) == 1 else "inconclusive"
        return {"version": context.get("version"), "retrieval_status": context["status"],
                "kind": "prior_ai_assessments", "techniques": list(techniques.values())}

    def mitre_context(self, visible_evidence_ids, budget, *, technique_ids=None):
        """Compact prior judgments; never present a resolved status without its facts."""
        from agents.investigation_evidence_rank import size
        state = self.mitre_projection()
        packet = {k: v for k, v in state.items() if k != "techniques"}
        packet.update(techniques=[], omitted_techniques=len(state["techniques"]))
        shown = set(visible_evidence_ids)
        for technique in state["techniques"]:
            tid = technique["technique_id"]
            if technique_ids is not None and tid not in technique_ids:
                continue
            supporting = sorted({r for a in technique["assessments"] for r in a["supporting"]})
            refuting = sorted({r for a in technique["assessments"] for r in a["refuting"]})
            visible = set(supporting + refuting) <= shown
            entry = {"technique_id": tid, "status": technique["status"] if visible else "inconclusive",
                     "supporting": supporting if visible else [], "refuting": refuting if visible else [],
                     "assessment_count": len(technique["assessments"])}
            entry['analytic_refs'] = sorted({r for a in technique['assessments'] for r in a.get('analytic_refs', [])})
            entry['missing_observables'] = list(dict.fromkeys(
                r for a in technique['assessments'] for r in a.get('missing_observables', [])))
            if not visible:
                entry["evidence_omitted"] = True
            elif technique["assessments"]:
                statuses = {a["status"] for a in technique["assessments"]}
                if len(statuses) == 1:
                    entry["rationale"] = technique["assessments"][0]["rationale"][:120]
                else:
                    entry["conflicting_or_incomplete_task_assessments"] = True
            packet["techniques"].append(entry)
            packet["omitted_techniques"] -= 1
            if size(packet) > budget:
                packet["techniques"].pop()
                packet["omitted_techniques"] += 1
        return packet if size(packet) <= budget else None
