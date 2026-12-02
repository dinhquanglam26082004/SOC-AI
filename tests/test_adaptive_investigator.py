"""Phase 4 tool batching with real isolated SQLite stores and a deterministic model client."""
from threading import Barrier

import pytest

from agents.investigation_inputs import InvestigationInputs
from agents.investigation_investigator import AdaptiveInvestigator
from agents.investigation_planning import InvestigationPlanning
from agents.investigation_schema import Limits, WorkflowError
from agents.investigation_store import InvestigationStore
from common.event_store import EventStore
from evaluation.run_planner import CASES, event
from test_investigation_planning import plan, replies, triage
from wazuh_integration.mapper import map_wazuh_alert


@pytest.fixture
def case(tmp_path):
    events = EventStore(tmp_path / "events.sqlite")
    audit = InvestigationStore(tmp_path / "audit.sqlite")
    alert, related = map(map_wazuh_alert, CASES["same_rule_login"])
    for record in (alert, related):
        events.accept(record, False)
    incident = audit.create(alert["id"], Limits().model_dump())["id"]
    inputs = InvestigationInputs(events, audit, incident_id=incident, agent_id=alert["agent"]["id"],
                                 allowed_tools={"search_auth_events", "search_file_changes", "get_event_details",
                                                "get_alert", "search_knowledge"})
    return inputs, audit, events


def action(label, tool="search_auth_events", *, args=None, depends=(), evidence_from=None):
    return {"id": label, "task_id": "T1", "tool": tool, "arguments": args or {},
            "question": "Which scoped records corroborate the session?", "rationale": "Use retained evidence",
            "hypothesis_ids": ["H1", "H2"], "depends_on": list(depends), "evidence_from": evidence_from}


def proposal(*actions):
    return {"actions": list(actions), "reason": "Collect records tied to this task"}


def lease(inputs):
    queue = inputs.task_queue()
    queue.submit(plan(), triage(), {"alert"})
    return queue.claim(lease_seconds=180)["checkpoint"]


def test_planner_task_single_call_with_independent_parallel_reads(case, monkeypatch):
    inputs, audit, _ = case
    admitted = InvestigationPlanning(inputs, client=replies(triage(), plan())).run(enqueue=True)
    assert admitted["status"] == "ok"
    checkpoint = inputs.task_queue().claim(lease_seconds=180)["checkpoint"]
    audit.add_evidence(checkpoint["incident_id"], "unrelated", "observed", {"full_log": "UNRELATED"},
                       "search_related_alerts", {})
    original = inputs.task_tools().execute
    ready = Barrier(2)

    def read(name, args, timeout=None):
        ready.wait(timeout=5)
        return original(name, args, timeout=timeout)

    def choices(packet):
        assert packet["task"]["id"] == "T1"
        assert packet["task"]["completion_criteria"] and packet["task"]["hypotheses"]
        assert packet["scope"]["agent_id"] == "001"
        # Collected incident evidence is ranked into the packet and its coverage is reported.
        assert packet["context_coverage"]["facts_shown_total"][0] == len(packet["evidence"])
        assert {"search_auth_events", "search_file_changes"} <= packet["tools"].keys()
        return proposal(action("A"), action("B", "search_file_changes"))

    monkeypatch.setattr(inputs.task_tools(), "execute", read)
    result = AdaptiveInvestigator(inputs, client=replies(choices)).run(checkpoint)
    assert result["status"] == "ok", result
    assert result["metrics"]["model"]["calls"] == 1 and result["metrics"]["model"]["prompt_tokens"] == 100
    assert result["metrics"]["tool_calls"] == 2 and result["metrics"]["cache_hits"] == 0
    first, second = result["actions"]
    assert first["evidence_ids"] and first["task_id"] == "T1" and first["hypothesis_ids"] == ["H1", "H2"]
    assert second["status"] == "empty"
    activity = audit.detail(checkpoint["incident_id"], section="activity", limit=80)["items"]
    assert any(row["kind"] == "task_batch" and row["metrics"]["tool_calls"] == 2 for row in activity)
    assert inputs.task_queue().snapshot()["tasks"][0]["status"] == "in_progress"


def test_duplicates_reuse_action_and_audit_without_spending_model_or_tool_budget(case):
    inputs, audit, _ = case
    checkpoint = lease(inputs)
    choices = proposal(action("A"), action("B", args={"agent_id": "001", "limit": 20}))
    investigator = AdaptiveInvestigator(inputs, client=replies(choices, choices))
    first = investigator.run(checkpoint)
    assert (first["metrics"]["tool_calls"], first["metrics"]["cache_hits"]) == (1, 1)
    assert first["actions"][0]["call_id"] == first["actions"][1]["call_id"]
    # The first batch's evidence is now in context, so the model decides again,
    # but the equivalent reads are served from the audit without new tool calls.
    second = investigator.run(checkpoint)
    assert not second["decision_reused"] and second["metrics"]["model"]["calls"] == 1
    assert (second["metrics"]["tool_calls"], second["metrics"]["cache_hits"]) == (0, 2)
    counts = audit.counts(checkpoint["incident_id"])
    # Replaying with an unchanged context reuses the decision and spends no budget.
    third = investigator.run(checkpoint)
    assert third["decision_reused"] and third["metrics"]["model"]["calls"] == 0
    assert (third["metrics"]["tool_calls"], third["metrics"]["cache_hits"]) == (0, 2)
    assert third["evidence_ids"] == first["evidence_ids"]
    after = audit.counts(checkpoint["incident_id"])
    assert after["tool"] == counts["tool"] and after["model"] == counts["model"]


def test_delayed_records_invalidate_prior_query_and_decision(case):
    inputs, _, events = case
    checkpoint = lease(inputs)
    choices = proposal(action("A"))
    investigator = AdaptiveInvestigator(inputs, client=replies(choices, choices))
    first = investigator.run(checkpoint)
    events.accept(map_wazuh_alert(event(3, groups=("authentication_success",),
                                       detail="sshd: Accepted publickey for deploy from 192.0.2.15",
                                       data={"srcip": "192.0.2.15", "dstuser": "deploy"})), False)
    second = investigator.run(checkpoint)
    assert not second["decision_reused"] and second["metrics"]["cache_hits"] == 0
    assert second["actions"][0]["returned_count"] == first["actions"][0]["returned_count"] + 1
    assert second["actions"][0]["fingerprint"] != first["actions"][0]["fingerprint"]


def test_new_selected_evidence_changes_decision_but_can_reuse_query(case):
    inputs, _, _ = case
    checkpoint = lease(inputs)
    choices = proposal(action("A"))

    def updated(packet):
        assert packet["evidence"]
        return choices

    investigator = AdaptiveInvestigator(inputs, client=replies(choices, updated))
    first = investigator.run(checkpoint)
    later = investigator.run(checkpoint, evidence_ids=first["evidence_ids"])
    assert not later["decision_reused"] and later["metrics"]["model"]["calls"] == 1
    assert later["metrics"]["tool_calls"] == 0 and later["metrics"]["cache_hits"] == 1


def test_dependent_details_bind_to_collected_event_after_parent(case, monkeypatch):
    inputs, _, _ = case
    checkpoint = lease(inputs)
    original = inputs.task_tools().execute
    calls = []

    def read(name, args, timeout=None):
        if name == "get_event_details":
            assert calls == ["search_auth_events"]
            assert args["evidence_id"].startswith("EV-")
        calls.append(name)
        return original(name, args, timeout=timeout)

    monkeypatch.setattr(inputs.task_tools(), "execute", read)
    # Reverse model order to exercise the dependency graph rather than list position.
    result = AdaptiveInvestigator(inputs, client=replies(proposal(
        action("B", "get_event_details", depends=("A",), evidence_from="A"), action("A")))).run(checkpoint)
    assert result["status"] == "ok", result
    assert calls == ["search_auth_events", "get_event_details"]
    child, parent = result["actions"]
    assert child["evidence_ids"] == parent["evidence_ids"][:1]


def test_accepts_bounded_model_explanation_longer_than_planner_field(case):
    inputs, _, _ = case
    reply = {**proposal(action("A")), "reason": "Review retained records before evaluating the explanation. " * 4}
    result = AdaptiveInvestigator(inputs, client=replies(reply)).run(lease(inputs))
    assert result["status"] == "ok" and result["metrics"]["tool_calls"] == 1


def test_error_blocks_children_and_remains_retryable(case, monkeypatch):
    inputs, audit, _ = case
    checkpoint = lease(inputs)
    original = inputs.task_tools().execute
    calls = []

    def broken(name, args, timeout=None):
        calls.append(name)
        return inputs.task_tools().envelope("error", error="local_query_failed")

    monkeypatch.setattr(inputs.task_tools(), "execute", broken)
    choices = proposal(action("A"), action("B", "get_event_details", depends=("A",), evidence_from="A"))
    investigator = AdaptiveInvestigator(inputs, client=replies(choices, choices))
    failed = investigator.run(checkpoint)
    assert failed["status"] == "failed", failed
    assert calls == ["search_auth_events"]
    assert [item["error"] for item in failed["actions"]] == ["local_query_failed", "dependency_failed"]
    monkeypatch.setattr(inputs.task_tools(), "execute", original)
    retried = investigator.run(checkpoint)
    assert retried["status"] == "ok", retried
    assert retried["metrics"]["tool_calls"] == 2 and retried["metrics"]["cache_hits"] == 0
    assert audit.counts(checkpoint["incident_id"])["tool"] == 3


def test_empty_parent_cannot_supply_event_evidence(case):
    inputs, _, _ = case
    checkpoint = lease(inputs)
    choices = proposal(action("A", "search_file_changes"),
                       action("B", "get_event_details", depends=("A",), evidence_from="A"))
    result = AdaptiveInvestigator(inputs, client=replies(choices)).run(checkpoint)
    assert result["status"] == "partial" and result["metrics"]["tool_calls"] == 1
    assert result["actions"][0]["status"] == "empty"
    assert result["actions"][1]["error"] == "dependency_evidence_missing"


def test_tool_budget_preserves_request_order_when_fewer_slots_than_actions(case):
    inputs, audit, _ = case
    checkpoint = lease(inputs)
    for index in range(5):
        audit.call(checkpoint["incident_id"], f"existing-{index}", "tool", "existing", {}, 6, lambda: {})
    choices = proposal(action("A", "search_file_changes"), action("B"))
    result = AdaptiveInvestigator(inputs, client=replies(choices)).run(checkpoint)
    assert result["status"] == "partial" and result["metrics"]["tool_calls"] == 1
    assert result["actions"][0]["status"] == "empty" and result["actions"][1]["error"] == "tool_budget"


@pytest.mark.parametrize("bad", [
    action("A", "ungranted_tool"),
    action("A", args={"sql": "invalid"}),
    action("A", args={"agent_id": "002"}),
    action("A", args={"since": "2020-01-01T00:00:00Z"}),
    action("A", args={"ip": "203.0.113.90"}),
    action("A", "get_alert", args={"alert_id": "different"}),
    action("A", "get_event_details", args={"evidence_id": "foreign"}),
])
def test_rejects_ungranted_tool_args_scope_and_evidence(case, bad):
    inputs, audit, _ = case
    checkpoint = lease(inputs)
    result = AdaptiveInvestigator(inputs, client=replies(proposal(bad))).run(checkpoint)
    assert result["status"] == "failed" and result["metrics"]["tool_calls"] == 0
    assert result["actions"][0]["error"] in {"tool_not_allowed", "invalid_scope_or_arguments"}
    assert audit.counts(checkpoint["incident_id"]).get("tool", 0) == 0


@pytest.mark.parametrize("choices", [
    proposal(action("A", depends=("B",)), action("B", depends=("A",))),
    proposal(action("A"), action("B"), action("C"), action("D")),
    proposal({**action("A"), "task_id": "OTHER"}),
    proposal({**action("A"), "hypothesis_ids": ["H404"]}),
])
def test_rejects_entire_invalid_batch_before_dispatch(case, choices):
    inputs, _, _ = case
    result = AdaptiveInvestigator(inputs, client=replies(choices)).run(lease(inputs))
    assert result["error"] == "invalid_task_decision" and result["metrics"]["tool_calls"] == 0


def test_stale_claim_cannot_dispatch(case):
    inputs, _, _ = case
    checkpoint = lease(inputs)
    inputs.task_queue().finish(checkpoint, "completed")
    with pytest.raises(WorkflowError, match="stale_task_claim"):
        AdaptiveInvestigator(inputs, client=replies()).run(checkpoint)
