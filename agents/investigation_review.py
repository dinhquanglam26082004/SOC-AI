"""Deterministic review gate for V2; never dispatches an LLM or a tool."""
import json
import time
from hashlib import sha256

from agents.investigation_findings import FindingsBoard
from agents.investigation_schema import WorkflowError
from agents.investigation_store import encode
from agents.investigation_query_memory import batch_has_gain, incident_batches, review_gain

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

    def _replan(self, plan, reason, *, evidence_ids=(), task_id=None, detail=None):
        budget = self.budget()
        if self._stop(budget) or not budget["replans"]:
            return self._decision(plan, "CONCLUDE", self._stop(budget) or "replan_budget", unresolved=True)
        refs = list(dict.fromkeys(evidence_ids))[:12]
        key = "review-replan-" + sha256(encode([plan["plan_version"], reason, task_id, refs, detail]).encode()).hexdigest()
        result = self._decision(plan, "REPLAN", reason, gate_id=key, task_id=task_id, evidence_ids=refs, detail=detail)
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
        unresolved, uncovered = self._unresolved(plan)
        if not unresolved and not uncovered:
            return self._decision(plan, "CONCLUDE", "plan_completed", unresolved=False)
        budget = self.budget()
        reason = self._stop(budget)
        if reason:
            return self._decision(plan, "CONCLUDE", reason, unresolved=True)
        completed = {t["id"] for t in tasks if t["status"] == "completed"}
        if any(t["status"] == "pending" and set(t["dependencies"]) <= completed for t in tasks):
            return self._decision(plan, "CONTINUE", "ready_task")
        if unresolved:
            return self._replan(plan, "unresolved_or_blocked_tasks")
        if uncovered:
            return self._replan(plan, "uncovered_knowledge_gaps")
        # Completing all tasks is not an incident verdict; Conclude still needs evidence/policy checks.
        return self._decision(plan, "CONCLUDE", "plan_completed", unresolved=False)

    def _batches(self, checkpoint):
        with self.audit.connect() as db:
            rows = db.execute("""SELECT result FROM calls WHERE incident_id=? AND kind='task_batch' AND state='completed'
                AND json_extract(args,'$.plan_version')=? AND json_extract(args,'$.task_id')=?
                ORDER BY started,id""", (self.incident_id, checkpoint["plan_version"], checkpoint["task_id"])).fetchall()
        return [json.loads(row["result"]) for row in rows]

    @staticmethod
    def _progress(batches):
        """Count consecutive rounds without new information, not new argument strings."""
        stagnant = 0
        for index, batch in enumerate(batches):
            stagnant = 0 if batch_has_gain(batch, batches[:index]) else stagnant + 1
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
                if assessment.get("replan_reason"):
                    return self._replan(plan, "ai_strategy_change", evidence_ids=assessment["replan_evidence_ids"], task_id=task["id"],
                                        detail=assessment["replan_reason"])
                return self.idle()
        # A valid assessment which says continue but requests nothing cannot
        # make progress by repeating the same model call. Never promote it to
        # completed; allow the ordinary next-task/replan policy to run.
        if assessment and batch.get("status") == "ok" and not batch.get("actions"):
            self.queue.finish(checkpoint, "inconclusive", reason="no_new_information")
            return self.idle()
        # A completed journal entry with a model error is not an interrupted
        # checkpoint. Finish the task explicitly; never blindly retry the LLM.
        if batch.get("error") in {"ollama_timeout", "ollama_unavailable", "insufficient_time_for_next_inference", "interrupted_call"}:
            self.queue.finish(checkpoint, "inconclusive", reason=batch["error"])
            return self.idle()
        prior = [b for b in incident_batches(self.audit, self.incident_id) if b.get("batch_id") != batch_id]
        usable = any(a.get("status") in {"ok", "empty", "truncated"} for a in batch.get("actions", []))
        if usable and prior and not review_gain(batch, prior, batch.get("visible_evidence_ids", [])):
            self.queue.finish(checkpoint, "inconclusive", reason="no_new_information")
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
            repeated = bool(current_queries and current_queries <= prior_queries and not batch_has_gain(batch, earlier))
        if stop or repeated or len(batches) >= self.max_batches or self._progress(batches) >= 2:
            reason = stop or ("no_new_information" if repeated else "task_batch_limit" if len(batches) >= self.max_batches else "no_new_information")
            self.queue.finish(checkpoint, "inconclusive", reason=reason)
            return self.idle()
        # Allow the next assessed round to interpret prior evidence even when tool slots are zero.
        # Phase 7 must enforce the global deadline and reserve conclusion resources before dispatch.
        return self._decision(plan, "RETRY_TASK", "assessment_or_more_evidence_needed", task_id=task["id"])
