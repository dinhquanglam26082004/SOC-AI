"""Answered tasks close cleanly, are not re-asked, and stay visible after a replan."""
import json
import sqlite3
from types import SimpleNamespace as NS

import pytest

from agents.investigation_dashboard import add_adaptive_detail
from agents.investigation_findings import TaskAssessment
from agents.investigation_replanning import ConditionalReplanner, PlanPatch
from agents.investigation_workflow_v2 import answered_unknowns_removed

QUESTION = "Có bao nhiêu lần đăng nhập thất bại được ghi nhận?"


def task(task_id, question=QUESTION, evidence=("auth",)):
    return {"id": task_id, "objective": "Đếm lần đăng nhập thất bại", "question": question, "gap": "G1",
            "hypotheses": ["H1"], "rationale": "Xác định brute force", "origins": ["G1"],
            "required_evidence": list(evidence), "candidate_sources": ["auth"], "priority": "high",
            "dependencies": [], "completion_criteria": "Có số lần thất bại"}


def assessment(outcome, **extra):
    return {"task_id": "T1", "findings": [], "hypotheses": [], "open_questions": [],
            "proposed_outcome": outcome, "completion_evidence_ids": ["EV-1"], **extra}


def test_completion_references_are_ignored_unless_the_task_is_completed():
    assert TaskAssessment.model_validate(assessment("continue")).completion_evidence_ids == []
    assert TaskAssessment.model_validate(assessment("inconclusive", outcome_reason="x")).completion_evidence_ids == []
    assert TaskAssessment.model_validate(assessment("completed", outcome_reason="x")).completion_evidence_ids == ["EV-1"]


def database():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE investigation_plans(incident_id,version,created,draft,triage,sources);
        CREATE TABLE investigation_tasks(incident_id,plan_version,task_id,status,reason,attempts);
        CREATE TABLE calls(incident_id,id,kind,name,state,started,finished,args,result);
        CREATE TABLE workflow_steps(incident_id,id,node,state,started,finished);""")
    return db


TRIAGE = {"facts": [{"value": "Login failed", "origin": "alert"}], "entities": [],
          "hypotheses": [{"id": "H1", "explanation": "Brute force", "kind": "malicious", "origins": ["alert"]}],
          "gaps": [{"id": "G1", "question": "Bao nhiêu lần thất bại?", "hypotheses": ["H1"]}], "queries": []}


def test_replan_rejects_a_reworded_repeat_of_an_earlier_question():
    db = database()
    draft = {"objective": "Đánh giá", "limitations": [], "tasks": [task("T1")]}
    db.execute("INSERT INTO investigation_plans VALUES('INV',1,0,?,?,'{}')", (json.dumps(draft), json.dumps(TRIAGE)))
    db.execute("INSERT INTO investigation_tasks VALUES('INV',1,'T1','inconclusive','no_new_information',1)")
    db.commit()
    queue = NS(_plan=lambda conn, version=None: {"version": 1, "draft": json.dumps(draft), "triage": json.dumps(TRIAGE)},
               clock=lambda: 0, _recover=lambda *a: None, _budget=lambda *a: (None, None),
               _state=lambda conn, version: {"T1": {"status": "inconclusive", "reason": "", "attempts": 1}})
    replanner = object.__new__(ConditionalReplanner)
    replanner.inputs = NS(planning_sources=lambda: {"auth": "observed"})
    replanner.queue, replanner.incident_id = queue, "INV"
    replanner.audit = NS(connect=lambda: db)
    # Same question, only the required evidence reworded into evidence IDs (as seen in a live run).
    patch = PlanPatch.model_validate({"reason": "no_new_information", "add": [task("T3", "  có bao nhiêu lần đăng nhập thất bại được ghi nhận ", ("EV-1",))],
                                      "update": [], "remove": [], "new_hypotheses": [], "new_gaps": []})
    with pytest.raises(ValueError, match="repeats the question of task T1"):
        replanner._apply(1, patch, {"alert"}, attempt_id="a1")


def test_report_unknowns_drop_task_questions_answered_by_findings():
    packet = {"task_status": [{"id": "T1", "question": QUESTION, "finding": "Có 8 lần thất bại."},
                              {"id": "T2", "question": "Có phiên đăng nhập thành công không?"}],
              "prior_ai_findings": []}
    unknowns = [QUESTION + "  ", "Có phiên đăng nhập thành công không?", "Tài khoản có được phép không?"]
    assert answered_unknowns_removed(unknowns, packet) == unknowns[1:]


def test_dashboard_shows_earlier_rounds_under_a_task_kept_by_a_replan():
    db = database()
    for version, tasks in ((1, [task("T1")]), (2, [task("T1"), task("T3", "Có phiên thành công không?")])):
        db.execute("INSERT INTO investigation_plans VALUES('INV',?,0,?,?,'{}')",
                   (version, json.dumps({"objective": "Đánh giá", "limitations": [], "tasks": tasks}), json.dumps(TRIAGE)))
    db.execute("INSERT INTO investigation_tasks VALUES('INV',2,'T1','inconclusive','no_new_information',2)")
    db.execute("INSERT INTO investigation_tasks VALUES('INV',2,'T3','pending',NULL,0)")
    for n, version, task_id in ((1, 1, "T1"), (2, 1, "T1"), (3, 2, "T3")):
        batch = {"batch_id": f"b{n}", "task_id": task_id, "plan_version": version, "status": "ok",
                 "actions": [{"tool": "search_auth_events", "status": "ok", "call_id": f"c{n}"}]}
        db.execute("INSERT INTO calls VALUES('INV',?,'task_batch','task_investigator','completed',?,?,?,?)",
                   (f"b{n}", n, n, json.dumps({"task_id": task_id, "plan_version": version}), json.dumps(batch)))
    db.execute("INSERT INTO calls VALUES('INV','fa1','findings_assessment','findings_board','completed',2,2,?,?)",
               (json.dumps({"plan_version": 1, "task_id": "T1"}),
                json.dumps({"plan_version": 1, "task_id": "T1", "findings": [{"statement": "Có 8 lần thất bại."}],
                            "proposed_outcome": "continue"})))
    detail = add_adaptive_detail(NS(connect=lambda: db),
                                 {"id": "INV", "summary": {"investigation_engine": "adaptive_v2"}, "items": []})
    tasks = {t["id"]: t for t in detail["adaptive"]["tasks"]}
    assert [b["batch_id"] for b in tasks["T1"]["batches"]] == ["b1", "b2"]
    assert tasks["T1"]["assessment"]["findings"][0]["statement"] == "Có 8 lần thất bại."
    assert [b["batch_id"] for b in tasks["T3"]["batches"]] == ["b3"]
    assert detail["adaptive"]["history"] == []  # not counted twice


def test_assessment_comes_before_actions_and_each_outcome_is_consistent():
    from agents.investigation_investigator import _format
    tools = {"search_auth_events": {"parameters": {"type": "object", "properties": {"username": {"type": "string"}}}}}
    task = {"id": "T1", "hypotheses": ["H1"]}
    schema = _format(task, tools, assess=True, visible_refs=["EV-1"])
    branches = {}
    for branch in schema["anyOf"]:
        assert list(branch["properties"]) == ["assessment", "reason", "actions"]  # judge first, then act
        name = branch["properties"]["assessment"]["$ref"].rsplit("/", 1)[1]
        branches[schema["$defs"][name]["properties"]["proposed_outcome"]["enum"][0]] = (schema["$defs"][name], branch)
    assert set(branches) == {"continue", "completed", "inconclusive"}
    assert branches["continue"][1]["properties"]["actions"]["minItems"] == 1
    completed, branch = branches["completed"]
    assert branch["properties"]["actions"]["maxItems"] == 0
    assert completed["properties"]["open_questions"]["maxItems"] == 0
    assert completed["properties"]["completion_evidence_ids"]["minItems"] == 1
    # Without visible evidence a task cannot be completed; without tools it cannot continue.
    bare = _format(task, {}, assess=True, visible_refs=[])
    assert len(bare["anyOf"]) == 1
