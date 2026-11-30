"""Phase 3 validation, SQLite transitions, and checkpoint recovery."""
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from typing import TypedDict

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph

from agents.investigation_inputs import InvestigationInputs
from agents.investigation_plan_schema import PlanValidationError
from agents.investigation_planning import InvestigationPlanning
from agents.investigation_schema import Limits, WorkflowError
from agents.investigation_store import InvestigationStore
from common.event_store import EventStore
from evaluation.run_planner import CASES
from test_investigation_planning import plan, replies, triage
from wazuh_integration.mapper import map_wazuh_alert


def task(task_id, *, source="auth", priority="high", depends=()):
    template = plan()["tasks"][0]
    return {**template, "id": task_id, "question": f"Which records answer {task_id}?",
            "priority": priority, "candidate_sources": [source], "dependencies": list(depends)}


def draft(*tasks):
    return {**plan(), "tasks": list(tasks)}


@pytest.fixture
def setup(tmp_path):
    events = EventStore(tmp_path / "events.sqlite")
    audit = InvestigationStore(tmp_path / "audit.sqlite")
    alert, nearby = map(map_wazuh_alert, CASES["same_rule_login"])
    for item in (alert, nearby):
        events.accept(item, False)

    def bind(*, tool_calls=6, model_calls=4):
        incident = audit.create(alert["id"], Limits(tool_calls=tool_calls, model_calls=model_calls).model_dump())["id"]
        return InvestigationInputs(events, audit, incident_id=incident, agent_id=alert["agent"]["id"],
                                   allowed_tools={"search_auth_events", "search_file_changes"})

    return bind, audit


@pytest.mark.parametrize(("bad_draft", "code"), [
    ({"objective": "x", "tasks": []}, "too_short"),
    (draft(task("A"), {**task("A"), "question": "Another question"}), "duplicate_task_id"),
    (draft(task("A"), {**task("B"), "priority": "low", "question": "  WHICH RECORDS answer A  ?"}), "duplicate_task"),
    (draft(task("A", depends=("B",)), task("B", depends=("A",))), "dependency_cycle"),
    (draft(task("A", source="process")), "source_not_permitted"),
    (draft(task("A", source="foreign_data")), "unknown_source"),
    (draft({**task("A"), "hypotheses": ["H404"]}), "unknown_hypothesis"),
])
def test_rejects_invalid_plan_without_writes(setup, bad_draft, code):
    bind, _ = setup
    queue = bind().task_queue()
    with pytest.raises(PlanValidationError) as caught:
        queue.submit(bad_draft, triage(), {"alert"})
    assert code in {item["code"] for item in caught.value.issues}
    assert queue.snapshot() is None


def test_budget_applies_on_admission_and_at_dispatch(setup):
    bind, audit = setup
    inputs = bind(tool_calls=1)
    queue = inputs.task_queue()
    with pytest.raises(PlanValidationError) as rejected:
        queue.submit(draft(task("A"), task("B")), triage(), {"alert"})
    assert rejected.value.issues[0] == {
        "code": "tool_budget", "message": "Each runnable task requires at least one remaining tool call",
        "required": 2, "available": 1,
    }
    queue.submit(draft(task("A")), triage(), {"alert"})
    audit.call(queue.incident_id, "read", "tool", "search_auth_events", {}, 1, lambda: {"status": "ok"})
    with pytest.raises(WorkflowError, match="tool_budget"):
        queue.claim()
    assert queue.snapshot()["tasks"][0]["status"] == "pending"
    queue.clock = lambda: time.time() + 1000
    with pytest.raises(WorkflowError, match="time_budget"):
        queue.claim()


def test_task_states_dependency_priority_and_idempotency(setup):
    bind, _ = setup
    queue = bind().task_queue()
    proposal = draft(task("C", depends=("A",)), task("A", priority="medium"),
                     task("B", priority="low"), task("D", source="fim"))
    admitted = queue.submit(proposal, triage(), {"alert"})
    assert admitted == queue.submit(proposal, triage(), {"alert"})
    assert [(t["id"], t["status"]) for t in admitted["tasks"]] == [
        ("C", "pending"), ("A", "pending"), ("B", "pending"), ("D", "blocked"),
    ]
    first = queue.claim()
    assert first["id"] == "A" and first["status"] == "in_progress"
    assert queue.claim() is None
    with pytest.raises(WorkflowError, match="plan_busy"):
        queue.submit(draft(task("E")), triage(), {"alert"}, expected_version=1)
    terminal = queue.finish(first["checkpoint"], "completed")
    assert terminal == queue.finish(first["checkpoint"], "completed")
    child = queue.claim()
    assert child["id"] == "C"
    assert queue.finish(child["checkpoint"], "inconclusive", reason="Coverage incomplete")["status"] == "inconclusive"
    version = queue.submit(draft(task("E")), triage(), {"alert"}, expected_version=1)
    assert version["plan_version"] == 2
    assert [t["status"] for t in queue.snapshot(1)["tasks"]] == ["inconclusive", "completed", "superseded", "superseded"]
    with pytest.raises(WorkflowError, match="plan_version_conflict"):
        queue.submit(draft(task("F")), triage(), {"alert"}, expected_version=1)


def test_blocked_dependencies_and_revoked_capability(setup):
    bind, _ = setup
    queue = bind().task_queue()
    tasks = draft(task("A", source="fim"), task("B", depends=("A",)),
                  task("C", depends=("B",)), task("D"))
    admitted = queue.submit(tasks, triage(), {"alert"})
    assert [t["reason"] for t in admitted["tasks"]] == [
        "no_observed_source", "dependency_blocked", "dependency_blocked", None,
    ]
    queue.sources = lambda: {"fim": "not_observed"}
    assert queue.claim() is None
    assert queue.snapshot()["tasks"][-1]["reason"] == "source_not_permitted"


def test_blocked_outcome_propagates_to_dependents(setup):
    bind, _ = setup
    queue = bind().task_queue()
    queue.submit(draft(task("A"), task("B", depends=("A",))), triage(), {"alert"})
    claim = queue.claim()
    with pytest.raises(ValueError):
        queue.finish(claim["checkpoint"], "blocked")
    queue.finish(claim["checkpoint"], "blocked", reason="Required audit data inaccessible")
    assert queue.claim() is None
    assert queue.snapshot()["tasks"][1]["reason"] == "dependency_blocked"


def test_concurrent_claim_and_recovery_with_existing_sqlite_saver(setup, tmp_path):
    bind, audit = setup
    queue = bind().task_queue()
    now = [time.time()]
    queue.clock = lambda: now[0]
    queue.submit(draft(task("A")), triage(), {"alert"})
    with ThreadPoolExecutor(max_workers=2) as pool:
        claim, = [result for result in pool.map(lambda _: queue.claim(lease_seconds=1), range(2)) if result]

    class State(TypedDict):
        task_checkpoint: dict

    graph = StateGraph(State)
    graph.add_node("checkpoint", lambda state: state)
    graph.add_edge(START, "checkpoint")
    graph.add_edge("checkpoint", END)
    checkpoint_path = tmp_path / "soc_checkpoints.sqlite3"
    config = {"configurable": {"thread_id": f"phase3:{queue.incident_id}"}}
    serde = JsonPlusSerializer(pickle_fallback=False, allowed_msgpack_modules=[])
    with closing(sqlite3.connect(checkpoint_path, check_same_thread=False)) as conn:
        graph.compile(checkpointer=SqliteSaver(conn, serde=serde)).invoke({"task_checkpoint": claim["checkpoint"]}, config)
    with closing(sqlite3.connect(checkpoint_path, check_same_thread=False)) as conn:
        saved = graph.compile(checkpointer=SqliteSaver(conn, serde=serde)).get_state(config).values["task_checkpoint"]
    queue.store = InvestigationStore(audit.path)
    assert queue.resume(saved)["attempts"] == 1
    previous_grant = queue.sources
    queue.sources = lambda: {}
    with pytest.raises(WorkflowError, match="source_not_permitted"):
        queue.resume(saved)
    queue.sources = previous_grant
    assert queue.recover() == 0
    now[0] += 2
    assert queue.recover() == 1
    assert queue.snapshot()["tasks"][0]["status"] == "pending"
    retried = queue.claim()
    assert retried["attempts"] == 2 and retried["checkpoint"] != saved
    with pytest.raises(WorkflowError, match="stale_task_claim"):
        queue.finish(saved, "completed")
    assert queue.finish(retried["checkpoint"], "completed")["status"] == "completed"


def test_planner_repairs_structured_validation_error_before_enqueue(setup):
    bind, _ = setup
    inputs = bind()

    def repair(packet):
        assert packet["validation_errors"][0]["code"] == "dependency_cycle"
        assert len(packet["validation_errors"]) == 1
        return draft(task("A"))

    output = InvestigationPlanning(inputs, client=replies(
        triage(), draft(task("A", depends=("A",))), repair)).run(enqueue=True)
    assert output["status"] == "ok", output
    assert output["task_queue"]["plan_version"] == 1
    assert inputs.task_queue().snapshot()["tasks"][0]["id"] == "A"
    assert output["model_calls"][1]["validation_errors"][0]["code"] == "dependency_cycle"


def test_planner_stops_repair_and_keeps_queue_empty(setup):
    bind, _ = setup
    inputs = bind(tool_calls=1)
    too_large = draft(task("A"), task("B"))
    output = InvestigationPlanning(inputs, client=replies(triage(), too_large, too_large)).run(enqueue=True)
    assert output["error"] == "invalid_planner"
    assert output["validation_errors"][0]["code"] == "tool_budget"
    assert len(output["model_calls"]) == 3 and inputs.task_queue().snapshot() is None


def test_planner_cannot_repair_after_model_budget_is_spent(setup):
    bind, _ = setup
    inputs = bind(model_calls=2)
    invalid = draft(task("A", depends=("A",)))
    output = InvestigationPlanning(inputs, client=replies(triage(), invalid)).run(enqueue=True)
    assert output["validation_errors"][0]["code"] == "dependency_cycle"
    assert len(output["model_calls"]) == 2 and inputs.task_queue().snapshot() is None


def test_guidance_or_cross_incident_evidence_cannot_admit_a_plan(setup):
    bind, audit = setup
    queue, foreign = bind().task_queue(), bind().task_queue()
    local_guidance = audit.add_evidence(queue.incident_id, "rag", "guidance", {}, "search_knowledge", {})
    foreign_observation = audit.add_evidence(foreign.incident_id, "event", "observed", {}, "search_auth_events", {})
    for ref in (local_guidance, foreign_observation):
        with pytest.raises(PlanValidationError, match="Factual reference"):
            queue.submit(draft({**task("A"), "origins": [ref]}), triage(), {"alert", ref})
