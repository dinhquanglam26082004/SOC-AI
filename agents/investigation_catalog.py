"""V2 discovery metadata. All event coverage is relative to one authorized scope."""
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from agents.investigation_tools import MODELS
from wazuh_integration.collection_policy import WAZUH_LOG_TYPES, ZEEK_LOG_TYPES


# Field paths describe possible stored fields. Individual records can omit them.
SOURCE_FIELDS = {
    "wazuh": "timestamp agent rule raw_event.location raw_event.full_log",
    "auth": "agent username src_ip event_id raw_event.full_log",
    "fim": "raw_event.syscheck.path raw_event.syscheck.event raw_event.syscheck.audit",
    "process": "raw_event.data.audit.exe raw_event.data.audit.command",
    "file_access": "raw_event.data.audit.file.name raw_event.data.audit.exe",
    "privilege": "raw_event.data.srcuser raw_event.data.dstuser raw_event.data.command",
    "account": "username rule raw_event.full_log",
    "rootcheck": "rule raw_event.full_log rootkit_snapshot",
    "zeek.ssh": "zeek_data.uid zeek_data.client zeek_data.server zeek_data.auth_success",
    "zeek.ssl": "zeek_data.uid zeek_data.server_name zeek_data.version zeek_data.cipher",
    "zeek.notice": "zeek_data.uid zeek_data.note zeek_data.msg",
    "zeek.files": "zeek_data.fuid zeek_data.mime_type zeek_data.filename",
    "zeek.dhcp": "zeek_data.client_addr zeek_data.host_name zeek_data.assigned_addr",
    "zeek.weird": "zeek_data.uid zeek_data.name zeek_data.addl",
    "zeek.conn": "zeek_data.uid zeek_data.proto zeek_data.conn_state zeek_data.duration zeek_data.orig_bytes zeek_data.resp_bytes",
    "zeek.dns": "zeek_data.uid zeek_data.query zeek_data.qtype_name zeek_data.rcode_name zeek_data.answers",
    "zeek.http": "zeek_data.uid zeek_data.host zeek_data.uri zeek_data.method zeek_data.status_code",
}

OBSERVATION_LIMITS = {
    "auth": "Retained records can include several reports of the same attempt.",
    "fim": "Path changes alone do not identify the actor or prove a read.",
    "process": "Audit observations depend on collection rules and do not enumerate live processes.",
    "file_access": "Only recorded audit reads are visible.",
    "privilege": "A request does not establish successful execution.",
    "account": "Recorded changes do not describe current account state.",
    "rootcheck": "Detector and endpoint observations require independent corroboration.",
    "zeek.conn": "Flow counters do not establish application availability.",
    "zeek.http": "Only decoded HTTP fields are visible.",
    "zeek.dns": "Queries and responses cover monitored traffic only.",
}

# Operational capabilities and their actual execution constraints, independent of routing.
CAPABILITIES = {
    "get_alert": ("event_store", "Read the original trigger", "Current alert ID only"),
    "search_related_alerts": ("event_store", "Find retained alerts", "Agent and time window"),
    "search_auth_events": ("auth", "Find authentication records and count attempts", "Only explicit protocol results count as attempts"),
    "search_zeek_connections": ("zeek.conn", "Read connection records", "Historical flows, no port filter"),
    "search_zeek_http": ("zeek.http", "Read HTTP request and response fields", "Only retained decoded HTTP"),
    "search_zeek_dns": ("zeek.dns", "Read DNS questions and answers", "Only retained DNS records"),
    "summarize_zeek_flows": ("zeek.conn", "Aggregate TCP flow counters", "Endpoint pair and port must match trigger"),
    "summarize_dns_activity": ("zeek.dns", "Count queries for a domain and its subdomains", "Explicit scoped interval"),
    "compare_dns_baseline": ("zeek.dns", "Compare two DNS distributions", "Equal non-overlapping scoped intervals"),
    "search_file_changes": ("fim", "Read recorded file changes", "Attribution requires who-data"),
    "search_process_events": ("process", "Read historical audit commands; does not independently verify hidden processes", "Historical audit_command records only"),
    "search_file_access": ("file_access", "Read audited file accesses", "Requires audit_watch_read records"),
    "search_privilege_events": ("privilege", "Read sudo and su events", "Request alone cannot establish execution"),
    "search_account_events": ("account", "Read recorded account and group changes", "Historical alerts only"),
    "search_rootkit_evidence": ("rootcheck", "Correlate hidden PID, Rootcheck, kernel modules/taint and endpoint snapshots", "Executor enforces trigger eligibility and correlation windows"),
    "get_event_details": ("evidence_store", "Expand a collected event", "Requires incident event evidence ID and scoped retained original"),
    "search_runbook": ("playbooks", "Read local playbook guidance", "Legacy retriever prioritizes exact identifiers"),
}


def tool_registry(allowed_tools, knowledge_model):
    registry = {}
    for name in sorted(allowed_tools):
        if name == "search_knowledge":
            source, capability, limit = "mitre,cve,playbooks", "Retrieve reference excerpts by question", "One requested corpus per query"
            model = knowledge_model
        else:
            source, capability, limit = CAPABILITIES[name]
            model = MODELS[name]
        registry[name] = {"source": source, "capability": capability, "limits": limit,
                          "parameters": model.model_json_schema()}
    return registry


def _families(row):
    if row["origin"] == "zeek":
        yield "zeek." + (row["log_type"] if row["log_type"] in ZEEK_LOG_TYPES else "other")
        return
    yield "wazuh"
    groups = set(json.loads(row["groups_json"] or "[]"))
    if row["category"] == "auth":
        yield "auth"
    if row["has_fim"]:
        yield "fim"
    if "audit_command" in groups:
        yield "process"
    if "audit_watch_read" in groups:
        yield "file_access"
    if groups & {"sudo", "su"} or row["decoder"] in {"sudo", "su"} or row["program"] in {"sudo", "su"}:
        yield "privilege"
    if "account_management" in groups or row["program"] in {"useradd", "usermod", "gpasswd", "groupadd"}:
        yield "account"
    if row["log_type"] == "rootcheck" or groups & {"rootcheck", "rootkit", "endpoint_snapshot", "kernel_monitoring"}:
        yield "rootcheck"


def data_catalog(path, scope, timeout, sample_size=256):
    """Inspect indexed metadata; no raw log text, tool calls or audit writes."""
    if type(sample_size) is not int or not 1 <= sample_size <= 256 or not 0 < timeout <= 60:
        raise ValueError("Catalog sample or timeout outside limits")
    entries = {key: {"fields": fields.split(), "status": "unavailable",
                     "observation_limit": OBSERVATION_LIMITS.get(key, "Only retained records in this scope are visible.")}
               for key, fields in sorted(SOURCE_FIELDS.items())}
    channels = {origin: {key: "unavailable" for key in sorted(names)}
                for origin, names in (("wazuh", WAZUH_LOG_TYPES), ("zeek", ZEEK_LOG_TYPES))}
    result = {"scope": dict(scope), "sources": entries, "log_channels": channels, "retention_days": None,
              "coverage": "Recent retained sample in the incident window. Collection health, completeness and retention policy are unknown."}
    sql = """
        WITH scoped AS (
            SELECT i.id,i.event_time,i.category,l.origin,l.log_type,
                   coalesce(e.payload,z.payload) AS body
            FROM investigation_event_index i JOIN log_index l ON i.id=l.id
            LEFT JOIN events e ON e.id=i.id LEFT JOIN zeek_logs z ON z.id=i.id
            WHERE i.agent_id=? AND i.event_time BETWEEN ? AND ?
            ORDER BY i.event_time DESC,i.id DESC LIMIT ?
        )
        SELECT event_time,category,origin,log_type,
               CASE WHEN json_type(body,'$.rule.groups')='array'
                    THEN json_extract(body,'$.rule.groups') END AS groups_json,
               json_extract(body,'$.raw_event.syscheck.path') IS NOT NULL AS has_fim,
               json_extract(body,'$.raw_event.decoder.name') AS decoder,
               json_extract(body,'$.raw_event.predecoder.program_name') AS program
        FROM scoped ORDER BY event_time DESC,id DESC
    """
    try:
        with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True,
                                     timeout=min(timeout, 0.5))) as db:
            deadline = time.monotonic() + timeout
            db.row_factory = sqlite3.Row
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 500)
            rows = db.execute(sql, (scope["agent_id"], scope["since"], scope["until"], sample_size + 1)).fetchall()
    except sqlite3.Error:
        return {**result, "status": "unavailable", "reason": "catalog_query_failed"}
    partial = len(rows) > sample_size
    unseen = "unknown" if partial else "not_observed"
    for names in channels.values():
        for key in names:
            names[key] = unseen
    for entry in entries.values():
        entry["status"] = unseen
    for row in rows[:sample_size]:
        channels[row["origin"]][row["log_type"]] = "observed"
        for key in _families(row):
            entry = entries.setdefault(key, {"fields": ["timestamp", "agent", "zeek_data"]})
            entry["status"] = "observed"
            entry.setdefault("log_types", set()).add(row["log_type"])
            entry.setdefault("last_observed", row["event_time"])
            entry["first_observed"] = row["event_time"]
            entry["sample_records"] = entry.get("sample_records", 0) + 1
    for entry in entries.values():
        if "log_types" in entry:
            entry["log_types"] = sorted(entry["log_types"])
    return {**result, "status": "partial" if partial else "ok", "sample_records": min(len(rows), sample_size)}
