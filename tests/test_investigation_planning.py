"""Structural and security contracts. Model quality is evaluated by the live benchmark."""
import json

import pytest

from agents import investigation_inputs
from agents.investigation_plan_schema import InvestigationPlan, TriageResult, validate_plan
from evaluation.run_planner import run_case


def triage(*, queries=()):
    return {
        "facts": [{"value": "Login logged", "origin": "alert"}],
        "entities": [{"value": "sync", "origin": "alert"}],
        "hypotheses": [
            {"id": "H1", "explanation": "Approved synchronization", "kind": "benign", "origins": ["alert"]},
            {"id": "H2", "explanation": "Unapproved account use", "kind": "malicious", "origins": ["alert"]},
        ],
        "gaps": [{"id": "G1", "question": "Was the session approved?", "hypotheses": ["H1", "H2"]}],
        "queries": list(queries),
    }


def plan():
    return {"objective": "Assess the session", "limitations": [], "tasks": [{
        "id": "T1", "objective": "Identify recorded login context", "question": "Which account and source recur?",
        "gap": "G1", "hypotheses": ["H1", "H2"], "rationale": "Compare historical authorization context",
        "origins": ["G1", "alert"], "required_evidence": ["Source IP and username from related authentication records"],
        "candidate_sources": ["auth"], "priority": "high", "dependencies": [],
        "completion_criteria": "Record matching rows and whether authorization remains unresolved",
    }]}


def replies(*results):
    queued = iter(results)

    def client(messages, *, schema, timeout):
        assert schema and timeout > 0
        content = json.loads(messages[-1]["content"])
        result = next(queued)
        if callable(result):
            result = result(content)
        return {"message": {"content": json.dumps(result)}, "done_reason": "stop",
                "prompt_eval_count": 100, "eval_count": 50}

    return client


def test_phase_two_handoff_contains_returned_evidence(tmp_path):
    def after_read(packet):
        assert packet["tools"] == []
        assert packet["evidence"]
        assert packet["preliminary_reads"][0]["tool"] == "search_auth_events"
        result = triage()
        result["facts"][0]["origin"] = packet["evidence"][0]["evidence_id"]
        return result

    def planner(packet):
        assert packet["candidate_sources"]["auth"] == "observed"
        assert packet["triage"]["gaps"][0]["id"] == "G1"
        assert packet["evidence"]
        return plan()

    result = run_case("same_rule_login", tmp_path, client=replies(
        triage(queries=[{"tool": "search_auth_events", "question": "What other logins were recorded?"}]),
        after_read, planner))
    assert result["status"] == "ok", result
    assert result["source_status_by_task"] == {"T1": {"auth": "observed"}}
    assert len(result["model_calls"]) == 3
    assert result["model_calls"][2]["prompt_tokens"] == 100
    assert result["preliminary_reads"][0]["items"] == 2


@pytest.mark.parametrize(("field", "value"), [
    ("hypotheses", ["H404"]), ("gap", "G404"), ("origins", ["G1", "foreign-evidence"]),
    ("dependencies", ["T1"]), ("dependencies", ["T404"]), ("candidate_sources", ["arbitrary_database"]),
])
def test_plan_rejects_invalid_references(field, value):
    draft = plan()
    draft["tasks"][0][field] = value
    with pytest.raises(ValueError):
        validate_plan(InvestigationPlan.model_validate(draft), TriageResult.model_validate(triage()), {"alert"}, {"auth"})


def test_invalid_output_never_returns_a_task_plan(tmp_path):
    invalid = plan()
    invalid["tasks"][0]["dependencies"] = ["T1"]
    result = run_case("same_rule_login", tmp_path, client=replies(triage(), invalid, invalid))
    assert result["error"] == "invalid_planner" and "plan" not in result
    assert result["model_calls"][-1]["validation_error"] == "Task dependency cycle"


def test_ungranted_tool_never_executes(tmp_path):
    invalid = triage(queries=[{"tool": "get_event_details", "question": "Read unrelated evidence"}])
    result = run_case("same_rule_login", tmp_path, client=replies(invalid, invalid))
    assert result["error"] == "invalid_triage" and result["preliminary_reads"] == []


def test_lookup_guidance_is_visible_without_becoming_a_fact(tmp_path, monkeypatch):
    def retrieve(args):
        assert args.corpus == "mitre"
        return {"ids": ["note"], "documents": ["Review authentication sources and audit results."],
                "metadatas": [{"type": "mitre", "source": "notes.txt"}]}

    def after_lookup(packet):
        assert packet["guidance"][0]["metadata"]["type"] == "mitre"
        assert not packet["evidence"]
        return triage()

    monkeypatch.setattr(investigation_inputs, "_retrieve", retrieve)
    result = run_case("same_rule_login", tmp_path, client=replies(
        triage(queries=[{"tool": "search_knowledge", "corpus": "mitre", "question": "What helps verify login attempts?"}]),
        after_lookup, plan()))
    assert result["status"] == "ok", result
    assert result["preliminary_reads"] == [{"tool": "search_knowledge", "status": "ok", "items": 1}]


def test_sparse_context_reports_absent_candidates(tmp_path):
    def planner(packet):
        assert packet["candidate_sources"]["auth"] == "not_observed"
        draft = plan()
        draft["tasks"][0]["candidate_sources"] = []
        draft["limitations"] = ["The current window has no retained authentication records"]
        return draft

    result = run_case("sparse_alert", tmp_path, client=replies(triage(), planner))
    assert result["status"] == "ok", result
    assert result["source_status_by_task"] == {"T1": {}}


def test_source_glossary_lists_every_source_without_trigger_ranking():
    from agents.investigation_planning import source_glossary
    from agents.investigation_catalog import tool_registry
    from agents.investigation_inputs import KnowledgeQuestion
    from agents.investigation_tools import MODELS
    registry = tool_registry(set(MODELS) | {"search_knowledge"}, KnowledgeQuestion)
    available = {entry["source"] for entry in registry.values()} - {"evidence_store", "playbooks", "mitre,cve,playbooks"}
    glossary = source_glossary(registry, available)
    assert list(glossary) == sorted(available)  # every source, ordered by name, none dropped
    assert len(json.dumps(glossary, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= 640
    # A source with several tools describes all of them when space allows.
    roomy = source_glossary(registry, {"zeek.dns"}, budget=2000)
    dns_caps = [e["capability"] for e in registry.values() if e["source"] == "zeek.dns"]
    assert len(dns_caps) == 3 and all(cap in roomy["zeek.dns"] for cap in dns_caps)
    # Too little room shortens descriptions but never drops sources.
    assert list(source_glossary(registry, available, budget=10)) == sorted(available)


def test_planner_grammar_pairs_each_gap_with_its_own_hypotheses(tmp_path):
    split = triage()
    split["gaps"] = [{"id": "G1", "question": "Was the session approved?", "hypotheses": ["H1"]},
                     {"id": "G2", "question": "Was the account misused?", "hypotheses": ["H2"]}]
    schemas = []
    valid = plan()
    valid["tasks"][0]["hypotheses"] = ["H1"]
    base = replies(split, valid)

    def client(messages, *, schema, timeout):
        schemas.append(schema)
        return base(messages, schema=schema, timeout=timeout)

    draft = plan()
    draft["tasks"][0]["hypotheses"] = ["H1", "H2"]  # G1 only tests H1
    result = run_case("same_rule_login", tmp_path, client=client)
    assert result["status"] == "ok", result
    variants = schemas[1]["properties"]["tasks"]["items"]["anyOf"]
    assert {(v["properties"]["gap"]["enum"][0], tuple(v["properties"]["hypotheses"]["items"]["enum"]))
            for v in variants} == {("G1", ("H1",)), ("G2", ("H2",))}
    # The validator still guards against a model that ignores the grammar, naming the allowed IDs.
    with pytest.raises(ValueError) as error:
        validate_plan(InvestigationPlan.model_validate(draft), TriageResult.model_validate(split), {"alert"}, {"auth"})
    assert {"code": "gap_hypothesis_mismatch", "allowed": ["H1"]}.items() <= error.value.issues[0].items()
