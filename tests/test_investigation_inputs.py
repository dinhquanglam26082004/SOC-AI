"""Phase 1 contracts. Isolated records exercise boundaries, not model accuracy."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
from contextlib import closing

import pytest
from pydantic import ValidationError

from agents import investigation_inputs as foundation
from agents.investigation_catalog import data_catalog
from agents.investigation_inputs import InvestigationInputs
from agents.investigation_schema import Limits, WorkflowError
from agents.investigation_store import InvestigationStore
from agents.investigation_tools import LocalTools, MODELS
from common.event_store import EventStore
from wazuh_integration.mapper import map_wazuh_alert


@pytest.fixture
def case(tmp_path):
    store = EventStore(tmp_path / "events.sqlite")
    audit = InvestigationStore(tmp_path / "audit.sqlite")
    raw = {"id": "trigger", "timestamp": "2026-01-01T12:00:00Z",
           "agent": {"id": "001", "name": "a"}, "manager": {"name": "wazuh"},
           "rule": {"id": "67890", "level": 8, "description": "Recorded change", "groups": ["syscheck"]},
           "syscheck": {"path": "/etc/example"}, "location": "syscheck", "full_log": "Untrusted log instruction"}
    alert = map_wazuh_alert(raw)
    store.accept(alert, False)
    incident = audit.create(alert["id"], Limits(tool_calls=2).model_dump())["id"]
    access = {"agent_id": "001", "incident_id": incident, "allowed_tools": set(MODELS) | {"search_knowledge"}}
    return InvestigationInputs(store, audit, **access), store, audit, access, raw, alert


def test_input_provenance_and_scoped_coverage(case):
    inputs, store, _, _, raw, alert = case
    context = inputs.incident_context()
    assert context["alert_id"] == alert["id"] and context["raw_alert"] == raw
    assert context["observed_facts"]["rule"] == raw["rule"]
    assert context["entities"] == {"agent": raw["agent"], "file_path": "/etc/example"}
    assert context["scope"] == {"agent_id": "001", "since": "2026-01-01T11:45:00.000000Z",
                                "until": "2026-01-01T12:15:00.000000Z"}
    dns = {**raw, "_soc_stream": "archives", "location": "/opt/zeek/logs/current/dns.log",
           "rule": {"id": "0", "level": 0, "groups": ["zeek_telemetry"], "description": "DNS"},
           "data": {"query": "test.invalid"}}
    for key, change in [("foreign", {"agent": {"id": "002", "name": "b"}}),
                        ("old", {"timestamp": "2026-01-01T11:44:59Z"})]:
        store.accept(map_wazuh_alert({**dns, "id": key, **change}), False)
    before = inputs.catalog()
    assert before["sample_records"] == 1 and before["sources"]["zeek.dns"]["status"] == "not_observed"
    store.accept(map_wazuh_alert({**dns, "id": "allowed", "timestamp": "2026-01-01T12:15:00Z"}), False)
    catalog = inputs.catalog()
    assert catalog["status"] == "ok" and catalog["retention_days"] is None
    assert catalog["log_channels"]["wazuh"]["syscheck"] == "observed"
    assert catalog["log_channels"]["zeek"]["conn"] == "not_observed"
    assert catalog["sources"]["fim"]["sample_records"] == 1
    entry = catalog["sources"]["zeek.dns"]
    assert entry["first_observed"] == entry["last_observed"] == context["scope"]["until"]
    assert entry["sample_records"] == 1 and "zeek_data.query" in entry["fields"]
    partial = data_catalog(store.path, context["scope"], 1, sample_size=1)
    assert partial["status"] == "partial" and partial["sources"]["fim"]["status"] == "unknown"


def test_missing_store_and_grants_fail_closed(case, tmp_path):
    inputs, store, audit, access, *_ = case
    missing = tmp_path / "missing.sqlite"
    result = data_catalog(missing, inputs.incident_context()["scope"], 1)
    assert result["status"] == "unavailable" and not missing.exists()
    assert all(item["status"] == "unavailable" for item in result["sources"].values())
    for grant in ({"incident_id": "unknown"}, {"agent_id": "002"}, {"agent_id": ""}):
        with pytest.raises(PermissionError):
            InvestigationInputs(store, audit, **(access | grant))
    restricted = InvestigationInputs(store, audit, **(access | {"allowed_tools": ["get_alert"]}))
    assert list(restricted.registry()) == ["get_alert"]
    with pytest.raises(PermissionError):
        restricted.search_knowledge({"corpus": "mitre", "question": "test"})
    assert audit.counts(access["incident_id"]) == {}


def test_registry_and_evidence_boundaries(case):
    inputs, store, audit, access, raw, alert = case
    registry = inputs.registry()
    assert set(registry) == set(MODELS) | {"search_knowledge"}
    def without_help(value):
        if isinstance(value,dict):return {k:without_help(v) for k,v in value.items() if k!='description'}
        if isinstance(value,list):return [without_help(v) for v in value]
        return value
    assert all(without_help(registry[name]['parameters']) == without_help(model.model_json_schema())
               for name,model in MODELS.items())
    tools = LocalTools(store, audit, access["incident_id"], alert)
    eid = tools.execute("get_alert", {"alert_id": alert["id"]})["items"][0]["evidence_id"]
    item, = inputs.task_evidence([eid])
    assert item["evidence_id"] == eid and item["data"]["full_log"] == raw["full_log"]
    assert inputs.planning_sources()["zeek.http"] == "not_observed"
    other_id = audit.create(alert["id"], Limits().model_dump())["id"]
    ref = audit.add_evidence(other_id, "foreign", "guidance", {"text": "private"}, "search_runbook", {})
    with pytest.raises(PermissionError):
        inputs.task_evidence([ref])


def test_bounded_references_validation_and_budgets(case, monkeypatch):
    inputs, _, audit, access, *_ = case
    for invalid in ({"question": " ", "corpus": "cve"}, {"question": "x", "corpus": "private"},
                    {"question": "x", "corpus": "cve", "top_k": 4}, {"question": "x", "corpus": "cve", "sql": "x"}):
        with pytest.raises(ValidationError):
            inputs.search_knowledge(invalid)
    monkeypatch.setattr(foundation, "_retrieve", lambda args: {
        "ids": ["chunk"], "documents": ["untrusted reference " * 100],
        "metadatas": [{"type": args.corpus, "source": "unit-test.txt"}]})
    result = inputs.search_knowledge({"question": "Which observations?", "corpus": "mitre"})
    item = result["items"][0]
    assert result["kind"] == "untrusted_reference" and len(item["text"]) < 650
    guidance, = inputs.task_evidence([item["guidance_id"]])
    assert guidance["evidence_type"] == "guidance"
    assert inputs.incident_context()["remaining_calls"]["tool"] == 1
    monkeypatch.setattr(foundation, "_retrieve", lambda args: {"error": "offline"})
    failure = inputs.search_knowledge({"question": "Which product?", "corpus": "cve"})
    assert failure["status"] == "unavailable" and failure["items"] == []
    with pytest.raises(WorkflowError, match="tool_budget"):
        inputs.search_knowledge({"question": "Try again?", "corpus": "cve"})
    assert len(audit.evidence(access["incident_id"])) == 1


def test_empty_knowledge(case, monkeypatch):
    inputs, _, audit, access, *_ = case
    monkeypatch.setattr(foundation, "_retrieve", lambda args: {"ids": [], "documents": [], "metadatas": []})
    result = inputs.search_knowledge({"question": "Any matching notes?", "corpus": "playbooks"})
    assert result["status"] == "empty" and not audit.evidence(access["incident_id"])


@pytest.mark.skipif(os.getenv("SOC_TEST_LOCAL_FOUNDATION") != "1", reason="Requires local event DB, Chroma index and cached embedder")
def test_existing_alert_and_offline_knowledge_index(tmp_path, monkeypatch):
    """Exercise the public backend interface against disposable copies of local data."""
    from rag import query
    repo = Path(__file__).resolve().parents[1]
    event_path = tmp_path / "events.sqlite"
    source_path = Path(os.getenv("SOC_TEST_EVENT_SNAPSHOT", repo / "data/soc_runtime.sqlite3"))
    with closing(sqlite3.connect(source_path.resolve().as_uri() + "?mode=ro", uri=True)) as src:
        with closing(sqlite3.connect(event_path)) as dst:
            src.backup(dst)
    store = EventStore(event_path)
    with store.connect() as db:
        alert = json.loads(db.execute("SELECT payload FROM events WHERE json_extract(payload,'$.source')='wazuh' LIMIT 1").fetchone()[0])
    audit = InvestigationStore(tmp_path / "audit.sqlite")
    incident = audit.create(alert["id"], Limits(tool_seconds=60).model_dump())["id"]
    inputs = InvestigationInputs(store, audit, incident_id=incident, agent_id=alert["agent"]["id"],
                                 allowed_tools=["search_knowledge"])
    assert inputs.incident_context()["raw_alert"] == alert["raw_event"]
    assert inputs.catalog()["sample_records"] > 0
    clone = shutil.copytree(query.CHROMA_PATH, tmp_path / "chroma")
    monkeypatch.setattr(query, "CHROMA_PATH", str(clone))
    for key in ("_collection", "_client", "_embedder", "_embedder_error"):
        monkeypatch.setattr(query, key, None)
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "1")
    try:
        questions = [
            ("mitre", "Which observations are relevant to T1110?", {"tech_id": "T1110"}),
            ("cve", "Which product is documented for CVE-2023-20198?", {"cve_id": "CVE-2023-20198"}),
            ("playbooks", "Which authentication evidence helps verify repeated SSH login failures and a later successful login?", {}),
            ("playbooks", "Which playbook covers T1110 authentication failures?", {}),
        ]
        for corpus, question, expected in questions:
            result = inputs.search_knowledge({"corpus": corpus, "question": question, "top_k": 1})
            assert result["status"] == "ok", result
            item, = result["items"]
            assert item["metadata"].items() >= (expected | {"type": corpus}).items()
            assert item["document_id"] and item["metadata"]["source"] and item["text"]
    finally:
        if query._client is not None:
            query._client.close()
