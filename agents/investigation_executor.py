"""Execute validated, read-only requests over an authorized incident's retained data."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import sqlite3
import time
from typing import Annotated
from uuid import uuid4

from pydantic import Field

from agents.investigation_context import compact_auth_summary, compact_dns_summary, compact_flow_summary
from agents.investigation_inputs import KnowledgeQuestion, PRELIMINARY_READS
from agents.investigation_query_memory import effective_arguments, scoped_revision
from agents.investigation_plan_schema import Explanation, HypothesisRefs, Label, Reference, StructuredOutput
from agents.investigation_schema import WorkflowError
from agents.investigation_store import encode


READ_OK = {"ok", "empty", "truncated"}
REFERENCE_TOOLS = {"search_runbook", "search_knowledge"}
ACTION_TEXT_LIMIT = 600
ActionText = Explanation(ACTION_TEXT_LIMIT)


class TaskAction(StructuredOutput):
    id: Label
    task_id: Label
    tool: Reference
    arguments: dict[str, str | int | None] = Field(max_length=12)
    question: ActionText
    rationale: ActionText
    hypothesis_ids: HypothesisRefs
    depends_on: list[Label] = Field(max_length=2)
    evidence_from: Label | None = None


class TaskDecision(StructuredOutput):
    actions: list[TaskAction] = Field(max_length=3)
    reason: ActionText

    def waves(self, task):
        remaining = {action.id: action for action in self.actions}
        if len(remaining) != len(self.actions):
            raise ValueError("Duplicate action ID")
        ids = remaining.keys()
        for action in self.actions:
            dependencies = set(action.depends_on)
            if action.task_id != task["id"] or set(action.hypothesis_ids) - set(task["hypotheses"]):
                raise ValueError("Action is outside the active task or hypothesis scope")
            if dependencies - ids or len(dependencies) != len(action.depends_on):
                raise ValueError("Invalid action dependencies")
            if action.evidence_from is not None and (
                action.tool != "get_event_details" or action.evidence_from not in dependencies
                or "evidence_id" in action.arguments
            ):
                raise ValueError("An evidence binding requires get_event_details and its declared dependency")
        completed, waves = set(), []
        while remaining:
            ready = [action for action in remaining.values() if set(action.depends_on) <= completed]
            if not ready:
                raise ValueError("Action dependency cycle")
            waves.append(ready)
            for action in ready:
                del remaining[action.id]
                completed.add(action.id)
        return waves


def digest(value):
    return sha256(encode(value).encode("utf-8")).hexdigest()


def event_revision(path):
    """Conservative generation stamp for the local SQLite database and its WAL."""
    database = Path(path).resolve()
    stamps = []
    for file in (database, database.with_name(database.name + "-wal")):
        try:
            stat = file.stat()
            stamps.append((stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns))
        except FileNotFoundError:
            if file == database:
                return None
            stamps.append(None)
        except OSError:
            return None
    return [str(database), stamps]


def query_fingerprint(tools, tool, args, *, batch_id=None, revisions=None):
    """Share exactly one cache identity between validation and execution."""
    revisions = {} if revisions is None else revisions
    if tool in REFERENCE_TOOLS:
        version = batch_id
    else:
        # Details and alert reads can depend on retained records outside the index.
        key = 'global' if tool in {'get_alert', 'get_event_details'} else tool == 'search_rootkit_evidence'
        if key not in revisions:
            revisions[key] = (event_revision(tools.store.path) if key == 'global' else
                              scoped_revision(tools.store.path, tools.agent, tools.since,
                                              tools.until, rootkit=key) or event_revision(tools.store.path))
        version = revisions[key] or batch_id
    if version is None:
        return None
    return digest([tool, args, tools.agent, tools.since, tools.until, version])


class TaskToolExecutor:
    def __init__(self, inputs, checkpoint, task, allowed_tools):
        self.inputs = inputs
        self.checkpoint = checkpoint
        self.task = task
        self.allowed_tools = allowed_tools
        self.tools = inputs.task_tools()
        self.audit = self.tools.audit
        self.incident_id = self.tools.incident_id
        self.batch_id = "task-batch-" + uuid4().hex

    def remaining(self):
        seconds = self.task["lease_until"] - time.time()
        if seconds <= 0:
            raise WorkflowError("stale_task_claim", "Task lease has ended")
        return seconds

    def _prepare(self, action, outcomes):
        if (action.tool not in self.allowed_tools or
                action.tool != "search_knowledge" and action.tool not in self.tools.allowed_tools):
            raise WorkflowError("tool_not_allowed", "Tool is outside the current task's offered grant")
        if any(outcomes[dep]["status"] not in READ_OK for dep in action.depends_on):
            raise WorkflowError("dependency_failed", "An action dependency did not produce a usable result")
        args = dict(action.arguments)
        if action.evidence_from is not None:
            factual = outcomes[action.evidence_from]["event_evidence_ids"]
            if not factual:
                raise WorkflowError("dependency_evidence_missing", "The dependency returned no collected event")
            args["evidence_id"] = factual[0]
        if action.tool == "search_knowledge":
            canonical = KnowledgeQuestion.model_validate(args).model_dump()
            offered = self.inputs.registry()['search_knowledge']['parameters']['properties']['corpus']['enum']
            if canonical['corpus'] not in offered:
                raise PermissionError('Knowledge corpus outside the current grant')
            return canonical
        canonical = self.tools.normalized_args(action.tool, args)
        # Validate before any cache lookup, not just before the physical read.
        if action.tool in {'summarize_dns_activity', 'compare_dns_baseline', 'summarize_zeek_flows'}:
            from datetime import datetime
            stamp = lambda v: datetime.fromisoformat(v.replace('Z', '+00:00'))
            lo, hi = stamp(self.tools.since), stamp(self.tools.until)
            start, end = stamp(canonical['since']), stamp(canonical['until'])
            if not lo <= start < end <= hi:
                raise ValueError('Interval outside incident scope')
            if action.tool == 'compare_dns_baseline':
                b0, b1 = stamp(canonical['baseline_since']), stamp(canonical['baseline_until'])
                if not lo <= b0 < b1 <= start or b1-b0 != end-start:
                    raise ValueError('Invalid baseline interval')
            if action.tool == 'summarize_zeek_flows':
                if (end-start).total_seconds() > 1800:
                    raise ValueError('Flow interval exceeds 30 minutes')
                self.tools.validate_flow_scope(canonical)
        if "agent_id" in canonical:
            self.tools.validate_event_scope(canonical)
        if action.tool == "get_alert" and canonical["alert_id"] != self.tools.alert["id"]:
            raise ValueError("Alert outside incident scope")
        if action.tool == "get_event_details":
            item, = self.inputs.task_evidence([canonical["evidence_id"]])
            if (item["evidence_type"] not in {"trigger", "observed"}
                    or str((item["data"].get("agent") or {}).get("id") or "") != self.tools.agent
                    or not self.tools.since <= (item.get("event_time") or "") <= self.tools.until):
                raise ValueError("Expected a collected event within the active incident scope")
        return effective_arguments(action.tool, canonical, self.tools.alert)

    def _outcome(self, action, result, *, arguments=None, call_id=None, fingerprint=None,
                 seconds=0, cached=False, executed=False):
        items = result.get("items", [])
        guidance = [item.get("guidance_id") or item.get("evidence_id") for item in items
                    if item.get("guidance_id") or item.get("evidence_type") == "guidance"]
        events = [item["evidence_id"] for item in items if item.get("evidence_type") in {"trigger", "observed"}]
        initial = [item["evidence_id"] for item in items
                   if item.get("evidence_id") and item["evidence_id"] not in guidance]
        if result.get("aggregate_evidence_id"):
            initial.append(result["aggregate_evidence_id"])
        observations = {key: result[key] for key in ("scope", "coverage", "truncated", "total_matched",
                        "aggregate_evidence_id", "count_unit", "detail", "interpretation", "target_pid",
                        "snapshot_count", "positive_snapshot_count", "source_coverage", "consolidated_count",
                        "candidate_limit_reached", "total_matched_is_lower_bound") if key in result}
        if "authentication_summary" in result:
            observations["authentication_summary"] = compact_auth_summary(result["authentication_summary"])
        if "summary" in result:
            summarize = compact_flow_summary if action.tool == "summarize_zeek_flows" else compact_dns_summary
            observations["summary"] = summarize(result["summary"])
        return {"action_id": action.id, "task_id": action.task_id, "tool": action.tool,
                "hypothesis_ids": action.hypothesis_ids, "question": action.question, "rationale": action.rationale,
                "depends_on": action.depends_on, "arguments": arguments,
                "status": result["status"], "error": result.get("error") or result.get("reason"),
                "evidence_ids": list(dict.fromkeys(initial)), "event_evidence_ids": events,
                "guidance_ids": list(dict.fromkeys(ref for ref in guidance if ref)),
                "returned_count": len(items), "observations": observations,
                "call_id": call_id, "fingerprint": fingerprint, "cache_hit": cached,
                "executed": executed, "query_seconds": seconds}

    def _dispatch(self, action, args, fingerprint):
        try:
            self.remaining()
        except WorkflowError as exc:
            return {"status": "blocked", "error": exc.code}, None, 0, False, False
        cached = self.audit.task_tool_cache(self.incident_id, fingerprint)
        if cached is not None:
            call_id, result = cached
            return result, call_id, 0, True, False
        call_id = "task-tool-" + uuid4().hex
        audit_args = {"task_id": action.task_id, "action_id": action.id, "hypothesis_ids": action.hypothesis_ids,
                      "plan_version": self.checkpoint["plan_version"], "batch_id": self.batch_id,
                      "arguments": args, "task_query_fingerprint": fingerprint}
        started = time.monotonic()
        dispatch_started = False
        query_seconds = 0

        def read():
            nonlocal dispatch_started, query_seconds
            timeout = min(self.remaining(), self.inputs.limits.tool_seconds)
            dispatch_started = True
            begin = time.monotonic()
            try:
                return self.tools.execute(action.tool, args, timeout=timeout)
            finally:
                query_seconds = time.monotonic() - begin

        try:
            if action.tool == "search_knowledge":
                timeout = min(self.remaining(), self.inputs.limits.tool_seconds)
                result = self.inputs.search_knowledge(args, timeout=timeout, call_id=call_id, audit_args=audit_args)
                dispatch_started = True
                query_seconds = time.monotonic() - started
            else:
                maximum = None if self.inputs.limits.progress_mode else self.inputs.limits.tool_calls
                result = self.audit.call(self.incident_id, call_id, "tool", action.tool, audit_args, maximum, read)
        except WorkflowError as exc:
            result = {"status": "blocked", "error": exc.code}
        except (sqlite3.Error, TimeoutError):
            result = {"status": "error", "error": "local_query_failed"}
        return result, call_id if dispatch_started else None, round(query_seconds, 6), False, dispatch_started

    def execute(self, decision):
        outcomes = {}
        for wave in decision.waves(self.task):
            revisions = {}
            groups = {}
            for action in wave:
                try:
                    self.remaining()
                    args = self._prepare(action, outcomes)
                except (ValueError, PermissionError):
                    outcomes[action.id] = self._outcome(action, {"status": "blocked",
                                                        "error": "invalid_scope_or_arguments"})
                    continue
                except WorkflowError as exc:
                    outcomes[action.id] = self._outcome(action, {"status": "blocked", "error": exc.code})
                    continue
                fingerprint = query_fingerprint(self.tools, action.tool, args,
                                                batch_id=self.batch_id, revisions=revisions)
                groups.setdefault(fingerprint, (args, []))[1].append(action)

            scheduled = [(key, args, actions) for key, (args, actions) in groups.items()]
            parallel = [group for group in scheduled if group[2][0].tool in PRELIMINARY_READS]

            def dispatch(group):
                key, args, actions = group
                return group, self._dispatch(actions[0], args, key)

            quota = self.inputs.incident_context()["remaining_calls"]["tool"] if groups else 0
            if len(parallel) > 1 and (quota is None or quota >= len(scheduled)):
                with ThreadPoolExecutor(max_workers=3, thread_name_prefix="task-read") as pool:
                    results = list(pool.map(dispatch, parallel))
                results.extend(dispatch(group) for group in scheduled if group[2][0].tool not in PRELIMINARY_READS)
            else:
                results = list(map(dispatch, scheduled))
            for group, response in results:
                key, args, actions = group
                result, call_id, seconds, cached, executed = response
                for index, action in enumerate(actions):
                    outcomes[action.id] = self._outcome(
                        action, result, arguments=args, call_id=call_id, fingerprint=key,
                        seconds=seconds if index == 0 else 0,
                        cached=cached or index > 0 and result["status"] in READ_OK, executed=executed and index == 0)
        return [outcomes[action.id] for action in decision.actions]
