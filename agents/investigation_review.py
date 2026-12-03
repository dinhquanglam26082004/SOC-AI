"""Deterministic review gate for V2; never dispatches an LLM or a tool."""
import json
import time
from hashlib import sha256

from agents.investigation_findings import FindingsBoard
from agents.investigation_schema import WorkflowError
from agents.investigation_store import encode

TERMINAL = {"completed", "inconclusive"}
MAX_REPLANS = 2


class ReviewGate:
    def __init__(self, inputs, *, max_batches=4, max_replans=2, reserve_model_calls=1):
        if (type(max_batches) is not int or not 1 <= max_batches <= 10
                or type(max_replans) is not int or not 0 <= max_replans <= MAX_REPLANS
                or type(reserve_model_calls) is not int or not 1 <= reserve_model_calls <= 2):
            raise ValueError("Invalid review limits")
        self.inputs = inputs
        self.board = FindingsBoard(inputs)
        self.queue, self.audit, self.incident_id = self.board.queue, self.board.audit, self.board.incident_id
        self.max_batches, self.max_replans = max_batches, max_replans
        self.reserve_model_calls = reserve_model_calls

    def budget(self):
        counts = self.audit.counts(self.incident_id)
        limits = self.inputs.limits
        with self.audit.connect() as db:
            row = db.execute("SELECT started FROM investigations WHERE id=?", (self.incident_id,)).fetchone()
            attempts = db.execute("SELECT COUNT(*) FROM calls WHERE incident_id=? AND kind='replan_attempt'",
                                  (self.incident_id,)).fetchone()[0]
        if row is None:
            raise WorkflowError("incident_missing", "Investigation no longer exists")
        seconds = None if limits.progress_mode else max(0, row["started"] + limits.seconds - time.time())
        return {"seconds": seconds, "model": None if limits.progress_mode else max(0, limits.model_calls - counts.get("model", 0)),
                "tool": None if limits.progress_mode else max(0, limits.tool_calls - counts.get("tool", 0)),
                "replans": max(0, self.max_replans - attempts)}

    def _stop(self, budget, *, need_tools=True):
        if budget["seconds"] is not None and budget["seconds"] <= 0:
            return "time_budget"
        if budget["model"] is not None and budget["model"] <= self.reserve_model_calls:
            return "model_budget_reserved"
        if need_tools and budget["tool"] == 0:
            return "tool_budget"
        return None

    def _decision(self, plan, route, reason, **extra):
        return {"route": route, "reason": reason, "plan_version": plan["plan_version"] if plan else None,
                "budget": self.budget(), **extra}

    def _replan(self, plan, reason, *, evidence_ids=(), task_id=None, detail=None, model_call_id=None):
        budget = self.budget()
        # PlanPatch + Decision + Assessment + terminal Decision + Conclusion.
        if self._stop(budget) or not budget["replans"] or (budget["model"] is not None and budget["model"] < 5):
            return None
        refs = list(dict.fromkeys(evidence_ids))[:12]
        key = "review-replan-" + sha256(encode([task_id, model_call_id, refs, detail]).encode()).hexdigest()
        with self.audit.connect() as db:
            attempted = db.execute("SELECT 1 FROM calls WHERE incident_id=? AND kind='replan_attempt' AND json_extract(args,'$.gate_id')=?",
                                   (self.incident_id, key)).fetchone()
        if attempted:
            return None
        result = self._decision(plan, "REPLAN", reason, gate_id=key, task_id=task_id, evidence_ids=refs,
                                detail=detail, model_call_id=model_call_id)
        return self.audit.call(self.incident_id, key, "review_gate", "review_gate", {"plan_version": plan["plan_version"]},
                               None, lambda: result)

    def _unresolved(self, plan):
        tasks = {t["id"]: t for t in plan["tasks"]}
        with self.audit.connect() as db:
            rows = db.execute("SELECT result FROM calls WHERE incident_id=? AND kind='plan_patch' AND state='completed' ORDER BY started,id", (self.incident_id,)).fetchall()
        links = {}
        for row in rows:
            item = json.loads(row["result"])
            if item.get("plan_version", 0) <= plan["plan_version"]:
                patch = item.get("patch", {})
                replacements = {t["id"]: t for t in patch.get("add", []) + patch.get("update", [])}
                for link in patch.get("resolves", []):
                    replacement = replacements.get(link["replacement_task_id"])
                    if replacement:
                        links[link["task_id"]] = (link["replacement_task_id"], replacement)
        # Only an explicitly linked replacement completed under the current plan
        # resolves an earlier inconclusive task. Never change its recorded status.
        resolved = {tid for tid, t in tasks.items() if t["status"] == "completed"}
        changed = True
        while changed:
            changed = False
            for tid, (replacement, definition) in links.items():
                a, b = tasks.get(tid), tasks.get(replacement)
                if (a and b and tid not in resolved and a["status"] == "inconclusive"
                        and replacement in resolved and all(b.get(k) == v for k, v in definition.items())
                        and a["gap"] == b["gap"]
                        and set(a["hypotheses"]) <= set(b["hypotheses"])):
                    resolved.add(tid)
                    changed = True
        uncovered = [g["id"] for g in plan["triage"]["gaps"] if not set(g["hypotheses"]) <= {
            h for t in tasks.values() if t["status"] == "completed" and t["gap"] == g["id"] for h in t["hypotheses"]}]
        return set(tasks) - resolved, uncovered

    def idle(self):
        """Call only between task leases. An ordinary completed task never implies replan."""
        self.queue.recover()
        plan = self.queue.snapshot()
        if not plan:
            return self._decision(plan, "CONCLUDE", "no_plan", unresolved=True)
        tasks = plan["tasks"]
        if any(t["status"] == "in_progress" for t in tasks):
            raise WorkflowError("plan_busy", "Use after_batch with the active checkpoint")
        # Pending data of a terminal failed task remains visible in Conclusion;
        # it must not prevent independent dependency-ready tasks from running.
        # Only an assessed, factual lead can request more tasks. Unresolved work
        # alone never calls Planner again; changing a query stays with Investigator.
        for task in tasks:
            if task["status"] not in TERMINAL:
                continue
            assessment = self.board.task_projection(plan["plan_version"], task["id"])["latest_outcome"] or {}
            if assessment.get("replan_reason") and assessment.get("replan_evidence_ids"):
                extension = self._replan(plan, "assessed_investigation_lead", task_id=task["id"],
                    evidence_ids=assessment["replan_evidence_ids"], detail=assessment["replan_reason"],
                    model_call_id=assessment["model_call_id"])
                if extension is not None:
                    return extension
        unresolved, uncovered = self._unresolved(plan)
        if not unresolved and not uncovered:
            return self._decision(plan, "CONCLUDE", "plan_completed", unresolved=False)
        budget = self.budget()
        reason = self._stop(budget, need_tools=False)
        if reason:
            return self._decision(plan, "CONCLUDE", reason, unresolved=True)
        completed = {t["id"] for t in tasks if t["status"] == "completed"}
        if any(t["status"] == "pending" and set(t["dependencies"]) <= completed for t in tasks):
            return self._decision(plan, "CONTINUE", "ready_task")
        if unresolved or uncovered:
            return self._decision(plan, "CONCLUDE", "unresolved_without_new_lead", unresolved=True)
        # Completing all tasks is not an incident verdict; Conclude still needs evidence/policy checks.
        return self._decision(plan, "CONCLUDE", "plan_completed", unresolved=False)

    def _batches(self, checkpoint):
        versions = self.queue.task_versions(checkpoint["plan_version"], checkpoint["task_id"])
        marks = ",".join("?" for _ in versions)
        with self.audit.connect() as db:
            rows = db.execute(f"""SELECT result FROM calls WHERE incident_id=? AND kind='task_batch' AND state='completed'
                AND json_extract(args,'$.plan_version') IN ({marks}) AND json_extract(args,'$.task_id')=?
                ORDER BY started,id""", (self.incident_id, *versions, checkpoint["task_id"])).fetchall()
        return [json.loads(row["result"]) for row in rows]

    def collection_stop(self, checkpoint):
        budget = self.budget()
        stop = self._stop(budget)
        if stop:
            return stop
        if budget["model"] is not None and budget["model"] < self.reserve_model_calls + 3:
            return "model_reserved_for_result_analysis"
        with self.audit.connect() as db:
            samples = db.execute("""SELECT name,finished-started AS seconds FROM calls
                WHERE incident_id=? AND kind='model' AND state='completed' AND finished IS NOT NULL
                AND name IN ('evidence_assessment','investigation_decision') ORDER BY started DESC LIMIT 6""",
                (self.incident_id,)).fetchall()
        if samples:
            observed = {name:max((r['seconds'] for r in samples if r['name']==name),default=max(r['seconds'] for r in samples))
                        for name in ('evidence_assessment','investigation_decision')}
            task=self.queue.resume(checkpoint)
            # Lease already excludes the final report reserve. This forecast
            # prevents a fresh read from consuming its own analysis time.
            needed=observed['evidence_assessment']+2*observed['investigation_decision']
            if task['lease_until']-time.time()<needed:
                return 'time_reserved_for_result_analysis'
        batches = [b for b in self._batches(checkpoint) if b.get("actions")]
        if len(batches) >= self.max_batches:
            return "task_batch_limit"
        if len(batches) > 1:
            current = batches[-1]
            earlier = batches[:-1]
            prior_queries = {encode([a.get("tool"), a.get("arguments")]) for b in earlier for a in b["actions"]}
            prior_refs = {ref for b in earlier for ref in b.get("evidence_ids", [])}
            queries = {encode([a.get("tool"), a.get("arguments")]) for a in current["actions"]}
            if queries <= prior_queries and not set(current.get("evidence_ids", [])) - prior_refs:
                return "no_new_information"
        return None

    @staticmethod
    def _progress(batches):
        """Evidence IDs and normalized successful query signatures, not DB-revision fingerprints."""
        seen_refs, seen_queries = set(), set()
        stagnant = 0
        for batch in batches:
            refs = set(batch.get("evidence_ids", []))
            queries = {encode([a.get("tool"), a.get("arguments")]) for a in batch.get("actions", [])
                       if a.get("status") in {"ok", "empty", "truncated"}}
            # An empty query can resolve a coverage question but does not establish safety.
            changed = bool(refs - seen_refs or queries - seen_queries)
            stagnant = 0 if changed else stagnant + 1
            seen_refs.update(refs)
            seen_queries.update(queries)
        return stagnant

    def after_batch(self, checkpoint, batch_id):
        """Accept only the audited result of the current lease; finish terminal proposals once."""
        task = self.queue.resume(checkpoint)
        plan = self.queue.snapshot(checkpoint["plan_version"])
        meta, batch = self.board._record(batch_id, "task_batch")
        if (meta.get("claim_token"), meta.get("task_id"), meta.get("plan_version")) != (
                checkpoint["claim_token"], task["id"], checkpoint["plan_version"]):
            raise WorkflowError("stale_task_batch", "Batch belongs to a different task lease")
        if (batch.get("batch_id"), batch.get("claim_token"), batch.get("task_id"), batch.get("plan_version")) != (
                batch_id, checkpoint["claim_token"], task["id"], checkpoint["plan_version"]):
            raise WorkflowError("stale_task_batch", "Batch payload does not match its audit metadata")
        batches = self._batches(checkpoint)
        if not batches or batches[-1].get("batch_id") != batch_id:
            raise WorkflowError("stale_task_batch", "Review must use the newest completed batch")
        self.board.ingest_batch(batch_id)
        pending = self.board.pending_results(checkpoint["plan_version"], task["id"])
        if batch.get('stage') in {'assessment', 'decision'}:
            return self._after_stage(checkpoint, batch, batches, pending)
        if pending:
            # Collection limits never discard the final result analysis.
            stop = self._stop(self.budget(), need_tools=False)
            failures = 0
            for previous in reversed(batches):
                if previous.get("actions") or not previous.get("error"):
                    break
                failures += 1
            if stop or failures >= 2:
                reason = "pending_analysis:" + (stop or "invalid_result_analysis")
                self.queue.finish(checkpoint, "inconclusive", reason=reason)
                return self._decision(plan, "CONCLUDE", reason, unresolved=True)
            return self._decision(plan, "RETRY_TASK", "pending_analysis", task_id=task["id"])
        assessment = batch.get("assessment")
        if assessment and batch.get("status") == "ok":
            _, persisted = self.board._record("findings-assessment-" + sha256(encode([
                checkpoint["plan_version"], task["id"], assessment["model_call_id"]]).encode()).hexdigest(), "findings_assessment")
            if persisted != assessment or batch.get("actions") and assessment["proposed_outcome"] != "continue":
                raise WorkflowError("invalid_task_assessment", "Batch assessment does not match its audit record")
            outcome = assessment["proposed_outcome"]
            if outcome in TERMINAL:
                # FindingsBoard has already checked references and terminal proposal structure.
                # Semantic sufficiency is proposed by AI, never inferred from query status.
                self.queue.finish(checkpoint, outcome, reason=assessment["outcome_reason"])
                plan = self.queue.snapshot()
                return self.idle()
        budget = self.budget()
        stop = self._stop(budget, need_tools=False)
        # Repeating the same normalized query with no new evidence is a stop signal,
        # even when the SQLite WAL revision changed. Do not claim success from repetition.
        def signatures(b):
            return {encode([a.get("tool"), a.get("arguments")]) for a in b.get("actions", []) if a.get("status") in {"ok","empty","truncated"}}
        repeated = False
        if len(batches)>1:
            earlier = batches[:-1]
            prior_queries = set().union(*(signatures(b) for b in earlier))
            prior_refs = {ref for b in earlier for ref in b.get("evidence_ids", [])}
            current_queries = signatures(batch)
            repeated = bool(current_queries and current_queries <= prior_queries and not set(batch.get("evidence_ids", []))-prior_refs)
        collection_stop = self.collection_stop(checkpoint)
        if stop or repeated or collection_stop or self._progress(batches) >= 2:
            reason = stop or collection_stop or "no_new_information"
            self.queue.finish(checkpoint, "inconclusive", reason=reason)
            return self.idle()
        # Allow the next assessed round to interpret prior evidence even when tool slots are zero.
        # Phase 7 must enforce the global deadline and reserve conclusion resources before dispatch.
        return self._decision(plan, "RETRY_TASK", "assessment_or_more_evidence_needed", task_id=task["id"])

    def _after_stage(self, checkpoint, batch, batches, pending):
        plan = self.queue.snapshot(checkpoint['plan_version'])
        stop = self._stop(self.budget(), need_tools=False)
        if batch.get('error'):
            # Only one repair of this stage. A valid assessment page resets the
            # failure streak; collection count ignores all assessment pages.
            failures = 0
            for previous in reversed(batches):
                if previous.get('stage') != batch['stage'] or not previous.get('error'):
                    break
                failures += 1
            if stop or failures>=2 or batch['error'].endswith('_repair_exhausted'):
                reason = ('pending_analysis:' if pending else '') + (stop or batch['error'])
                self.queue.finish(checkpoint, 'inconclusive', reason=reason)
                return self.idle()
            return self._decision(plan, 'RETRY_TASK', 'pending_analysis' if pending else 'decision_repair', task_id=checkpoint['task_id'])
        if pending:
            if stop:
                self.queue.finish(checkpoint, 'inconclusive', reason='pending_analysis:'+stop)
                return self.idle()
            return self._decision(plan, 'RETRY_TASK', 'pending_analysis', task_id=checkpoint['task_id'])
        if batch['stage']=='decision':
            decision = self.board.task_projection(checkpoint['plan_version'], checkpoint['task_id'])['latest_outcome']
            if not decision or decision.get('execution_batch_id') != batch['batch_id'] or decision != batch.get('decision'):
                raise WorkflowError('invalid_task_decision', 'Decision is not durably accepted')
            if decision['proposed_outcome'] in TERMINAL:
                self.queue.finish(checkpoint, decision['proposed_outcome'], reason=decision['outcome_reason'])
                return self.idle()
        if stop:
            self.queue.finish(checkpoint, 'inconclusive', reason=stop)
            return self.idle()
        return self._decision(plan, 'RETRY_TASK', 'decision_needed', task_id=checkpoint['task_id'])
