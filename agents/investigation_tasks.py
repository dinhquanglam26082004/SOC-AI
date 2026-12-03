"""Durable scheduling for one authorized investigation plan."""
import json
import math
import time
from uuid import uuid4

from pydantic import ValidationError

from agents.investigation_catalog import SOURCE_FIELDS
from agents.investigation_plan_schema import (
    InvestigationPlan, InvestigationTask, PlanValidationError, TriageResult, schema_issues, validate_plan, validate_triage,
)
from agents.investigation_schema import Limits, WorkflowError
from agents.investigation_store import encode
from agents.investigation_mitre import validate_references


KNOWN_SOURCES = SOURCE_FIELDS.keys() | {"event_store"}
PRIORITY = {"high": 0, "medium": 1, "low": 2}
OUTCOMES = {"completed", "inconclusive", "blocked"}


class InvestigationTaskQueue:
    """Create via InvestigationInputs using a trusted incident grant."""

    def __init__(self, store, incident_id, sources, *, clock=time.time):
        self.store = store
        self.incident_id = incident_id
        self.sources = sources
        self.clock = clock

    def _budget(self, db, now):
        row = db.execute("SELECT started,summary FROM investigations WHERE id=?", (self.incident_id,)).fetchone()
        if not row:
            raise WorkflowError("incident_missing", "Investigation no longer exists")
        limits = Limits.model_validate(json.loads(row["summary"])["limits"])
        if limits.progress_mode:
            return None, None
        expires = row["started"] + limits.seconds
        if now >= expires:
            raise WorkflowError("time_budget", "Investigation time budget exhausted")
        used = db.execute("SELECT COUNT(*) FROM calls WHERE incident_id=? AND kind='tool'",
                          (self.incident_id,)).fetchone()[0]
        return max(0, limits.tool_calls - used), expires

    def _plan(self, db, version=None):
        if version is None:
            return db.execute("""SELECT * FROM investigation_plans WHERE incident_id=?
                                 ORDER BY version DESC LIMIT 1""", (self.incident_id,)).fetchone()
        return db.execute("SELECT * FROM investigation_plans WHERE incident_id=? AND version=?",
                          (self.incident_id, version)).fetchone()

    def _state(self, db, version):
        rows = db.execute("SELECT * FROM investigation_tasks WHERE incident_id=? AND plan_version=?",
                          (self.incident_id, version)).fetchall()
        return {row["task_id"]: row for row in rows}

    def _snapshot(self, db, row):
        if row is None:
            return None
        draft = json.loads(row["draft"])
        state = self._state(db, row["version"])
        initial = db.execute("SELECT triage FROM investigation_plans WHERE incident_id=? ORDER BY version LIMIT 1",
                             (self.incident_id,)).fetchone()
        return {"incident_id": self.incident_id, "plan_version": row["version"], "created": row["created"],
                "objective": draft["objective"], "limitations": draft["limitations"],
                "initial_triage": json.loads(initial[0]),
                "triage": json.loads(row["triage"]), "source_status": json.loads(row["source_status"]),
                "tasks": [self._task_view(task, state[task["id"]]) for task in draft["tasks"]]}

    def task_versions(self, version, task_id):
        """Inherit history only through consecutive snapshots of an unchanged task."""
        with self.store.connect() as db:
            rows = db.execute("""SELECT version,draft FROM investigation_plans WHERE incident_id=?
                AND version<=? ORDER BY version DESC""", (self.incident_id, version)).fetchall()
        versions, definition = [], None
        for row in rows:
            task = next((t for t in json.loads(row["draft"])["tasks"] if t["id"] == task_id), None)
            if task is None:
                break
            current = InvestigationTask.model_validate(task).model_dump()
            if definition is not None and current != definition:
                break
            definition = current
            versions.append(row["version"])
        return versions

    @staticmethod
    def _task_view(task, row):
        return {**task, **{key: row[key] for key in ("status", "reason", "attempts", "lease_until")}}

    def snapshot(self, version=None):
        with self.store.connect() as db:
            db.execute("BEGIN")
            return self._snapshot(db, self._plan(db, version))

    def submit(self, draft, triage, factual_refs, *, expected_version=0):
        """Admit a plan or replace an idle plan with an explicit version match."""
        if type(expected_version) is not int or expected_version < 0:
            raise ValueError("expected_version must be a nonnegative integer")
        if (isinstance(factual_refs, (str, bytes)) or len(factual_refs) > 13
                or any(not isinstance(ref, str) or not 0 < len(ref) <= 128 for ref in factual_refs)):
            raise ValueError("Expected at most thirteen visible factual reference IDs")
        factual_refs = set(factual_refs)
        try:
            draft = InvestigationPlan.model_validate(draft)
            triage = TriageResult.model_validate(triage)
        except ValidationError as exc:
            raise PlanValidationError(schema_issues(exc)) from exc

        draft_json, triage_json = encode(draft.model_dump()), encode(triage.model_dump())
        sources = self.sources()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            active = self._plan(db)
            current = active["version"] if active else 0
            if current != expected_version:
                if (current == expected_version + 1 and active["draft"] == draft_json
                        and active["triage"] == triage_json):
                    return self._snapshot(db, active)
                raise WorkflowError("plan_version_conflict", "Active plan version differs from expected version")

            remaining, _ = self._budget(db, now)
            dossier = json.loads(db.execute("SELECT summary FROM investigations WHERE id=?",
                                           (self.incident_id,)).fetchone()[0])
            try:
                validate_references([*triage.hypotheses, *draft.tasks], dossier.get("mitre_context"))
            except ValueError as exc:
                raise PlanValidationError([{"code": "invalid_mitre_reference", "message": str(exc)}]) from exc
            # The caller supplies the IDs visible to Planner. The store confirms
            # which factual records actually exist in this authorized dossier.
            triage_refs = {item.origin for item in triage.facts + triage.entities}
            triage_refs.update(ref for item in triage.hypotheses for ref in item.origins)
            requested = (factual_refs | triage_refs) - {"alert"}
            if requested:
                marks = ",".join("?" for _ in requested)
                available = {row[0] for row in db.execute(
                    f"""SELECT id FROM evidence WHERE incident_id=? AND id IN ({marks})
                        AND kind IN ('trigger','observed','aggregate')""", (self.incident_id, *sorted(requested)))}
                if requested - available:
                    raise PlanValidationError([{"code": "invalid_evidence_scope",
                                                "message": "Factual reference is unavailable in this incident"}])
            try:
                validate_triage(triage, triage_refs | factual_refs | {"alert"}, {q.tool for q in triage.queries})
            except ValueError as exc:
                raise PlanValidationError([{"code": "invalid_triage", "message": str(exc)}]) from exc
            blocked = validate_plan(draft, triage, factual_refs | {"alert"}, sources, remaining_tools=remaining,
                                    known_sources=KNOWN_SOURCES | sources.keys())

            version = current + 1
            if active:
                self._recover(db, current, now)
                if any(row["status"] == "in_progress" for row in self._state(db, current).values()):
                    raise WorkflowError("plan_busy", "An active task still owns a lease")
                db.execute("""UPDATE investigation_tasks SET status='superseded',reason='plan_replaced'
                              WHERE incident_id=? AND plan_version=? AND status IN ('pending','blocked')""",
                           (self.incident_id, current))
            db.execute("INSERT INTO investigation_plans VALUES(?,?,?,?,?,?)",
                       (self.incident_id, version, now, draft_json, triage_json, encode(sources)))
            db.executemany("""INSERT INTO investigation_tasks
                             (incident_id,plan_version,task_id,status,reason) VALUES(?,?,?,?,?)""",
                           [(self.incident_id, version, task.id, "blocked" if task.id in blocked else "pending",
                             blocked.get(task.id)) for task in draft.tasks])
            return self._snapshot(db, self._plan(db, version))

    def _recover(self, db, version, now):
        return db.execute("""UPDATE investigation_tasks SET status='pending',reason='lease_expired',
                             claim_token=NULL,lease_until=NULL
                             WHERE incident_id=? AND plan_version=? AND status='in_progress' AND lease_until<=?""",
                          (self.incident_id, version, now)).rowcount

    def recover(self):
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            plan = self._plan(db)
            return self._recover(db, plan["version"], self.clock()) if plan else 0

    def _block_dependencies(self, db, version, draft, state):
        statuses = {key: row["status"] for key, row in state.items()}
        while True:
            blocked = [task["id"] for task in draft["tasks"] if statuses[task["id"]] == "pending"
                       and any(statuses[dep] in {"inconclusive", "blocked", "superseded"} for dep in task["dependencies"])]
            if not blocked:
                return
            for task_id in blocked:
                statuses[task_id] = "blocked"
                db.execute("""UPDATE investigation_tasks SET status='blocked',reason='dependency_blocked'
                              WHERE incident_id=? AND plan_version=? AND task_id=?""",
                           (self.incident_id, version, task_id))

    def claim(self, *, lease_seconds=60):
        """Lease a dependency-ready task and return its serializable checkpoint reference."""
        if type(lease_seconds) not in (int, float) or not math.isfinite(lease_seconds) or not 0 < lease_seconds <= 3600:
            raise ValueError("lease_seconds must be greater than zero and at most 3600")
        sources = self.sources()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            plan = self._plan(db)
            if plan is None:
                return None
            now = self.clock()
            version = plan["version"]
            self._recover(db, version, now)
            state = self._state(db, version)
            if any(row["status"] == "in_progress" for row in state.values()):
                return None
            draft = json.loads(plan["draft"])
            for task in draft["tasks"]:
                if state[task["id"]]["status"] != "pending":
                    continue
                candidates = task["candidate_sources"]
                reason = None
                if set(candidates) - sources.keys():
                    reason = "source_not_permitted"
                elif not any(sources[name] in {"observed", "retained_alert"} for name in candidates):
                    reason = "no_observed_source"
                if reason:
                    db.execute("""UPDATE investigation_tasks SET status='blocked',reason=?
                                  WHERE incident_id=? AND plan_version=? AND task_id=?""",
                               (reason, self.incident_id, version, task["id"]))
            self._block_dependencies(db, version, draft, self._state(db, version))
            state = self._state(db, version)
            ready = [task for task in draft["tasks"] if state[task["id"]]["status"] == "pending"
                     and all(state[dep]["status"] == "completed" for dep in task["dependencies"])]
            if not ready:
                return None
            # Budget denial leaves any completed recovery or source checks committed.
            try:
                remaining, deadline = self._budget(db, now)
                if remaining == 0:
                    raise WorkflowError("tool_budget", "Investigation tool budget exhausted")
            except WorkflowError:
                db.commit()
                raise
            task = min(ready, key=lambda item: PRIORITY[item["priority"]])
            token = uuid4().hex
            expiry = min(now + lease_seconds, deadline) if deadline is not None else now + lease_seconds
            db.execute("""UPDATE investigation_tasks SET status='in_progress',reason=NULL,claim_token=?,
                          lease_until=?,attempts=attempts+1 WHERE incident_id=? AND plan_version=? AND task_id=?""",
                       (token, expiry, self.incident_id, version, task["id"]))
            row = self._state(db, version)[task["id"]]
            return {**self._task_view(task, row), "checkpoint": {"incident_id": self.incident_id,
                    "plan_version": version, "task_id": task["id"], "claim_token": token}}

    def _resolve(self, db, checkpoint):
        if not isinstance(checkpoint, dict) or checkpoint.get("incident_id") != self.incident_id:
            raise WorkflowError("stale_task_claim", "Task is outside the authorized incident")
        if (type(checkpoint.get("plan_version")) is not int or not isinstance(checkpoint.get("task_id"), str)
                or not isinstance(checkpoint.get("claim_token"), str)):
            raise WorkflowError("stale_task_claim", "Task checkpoint is invalid")
        version, task_id = checkpoint["plan_version"], checkpoint["task_id"]
        plan = self._plan(db, version)
        row = self._state(db, version).get(task_id) if plan else None
        if row is None or not row["claim_token"] or row["claim_token"] != checkpoint["claim_token"]:
            raise WorkflowError("stale_task_claim", "Task claim is no longer valid")
        draft = json.loads(plan["draft"])
        task = next(item for item in draft["tasks"] if item["id"] == task_id)
        return row, draft, task

    def resume(self, checkpoint):
        sources = self.sources()
        with self.store.connect() as db:
            db.execute("BEGIN")
            row, _, task = self._resolve(db, checkpoint)
            if row["status"] != "in_progress" or row["lease_until"] <= self.clock():
                raise WorkflowError("stale_task_claim", "Task lease has ended")
            if set(task["candidate_sources"]) - sources.keys():
                raise WorkflowError("source_not_permitted", "Task sources outside the current grant")
            return {**self._task_view(task, row), "checkpoint": dict(checkpoint)}

    def extend_lease(self, checkpoint, *, deadline):
        """Extend the current owner's lease, bounded by the original workflow budget.

        Never revive an expired/replaced claim or reset the incident start time.
        The V2 caller supplies the deadline after reserving conclusion time.
        """
        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            raise ValueError("Expected a finite absolute lease deadline")
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row, _, task = self._resolve(db, checkpoint)
            active = self._plan(db)
            now = self.clock()
            if (active["version"] != checkpoint["plan_version"] or row["status"] != "in_progress"
                    or row["lease_until"] <= now):
                raise WorkflowError("stale_task_claim", "Cannot extend an expired or replaced task lease")
            _, workflow_deadline = self._budget(db, now)
            expiry = min(deadline, workflow_deadline) if workflow_deadline is not None else deadline
            if expiry <= now:
                raise WorkflowError("time_budget", "No assessment time remains before the workflow deadline")
            if expiry > row["lease_until"]:
                db.execute("UPDATE investigation_tasks SET lease_until=? WHERE incident_id=? AND plan_version=? AND task_id=?",
                           (expiry, self.incident_id, checkpoint["plan_version"], task["id"]))
            return self._task_view(task, self._state(db, checkpoint["plan_version"])[task["id"]])

    def finish(self, checkpoint, status, *, reason=None):
        if status not in OUTCOMES or (status != "completed" and not reason):
            raise ValueError("A worker must submit a supported outcome and explain incomplete tasks")
        if reason is not None and (not isinstance(reason, str) or not reason.strip() or len(reason) > 600):
            raise ValueError("Expected a nonempty outcome reason of at most 600 characters")
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row, draft, task = self._resolve(db, checkpoint)
            if row["status"] == status and row["reason"] == reason:
                return self._task_view(task, row)
            if row["status"] != "in_progress" or row["lease_until"] <= self.clock():
                raise WorkflowError("stale_task_claim", "Task lease has ended or outcome has already been recorded")
            version = row["plan_version"]
            db.execute("""UPDATE investigation_tasks SET status=?,reason=?,lease_until=NULL
                          WHERE incident_id=? AND plan_version=? AND task_id=?""",
                       (status, reason, self.incident_id, version, task["id"]))
            self._block_dependencies(db, version, draft, self._state(db, version))
            return self._task_view(task, self._state(db, version)[task["id"]])
