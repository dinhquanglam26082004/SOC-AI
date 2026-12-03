"""Backend interface for a single authorized incident. No model dispatch."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from copy import deepcopy
import json
from threading import BoundedSemaphore
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from agents.investigation_catalog import data_catalog, tool_registry
from agents.investigation_context import bounded
from agents.investigation_schema import Limits
from agents.investigation_tools import LocalTools, MODELS


class KnowledgeQuestion(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    question: str = Field(min_length=1, max_length=600)
    corpus: Literal["mitre", "cve", "playbooks"]
    top_k: int = Field(default=2, ge=1, le=3)


# Simple, scoped searches of retained data; the executor may run these in parallel.
PRELIMINARY_READS = frozenset({
    "search_related_alerts", "search_auth_events", "search_zeek_connections",
    "search_zeek_dns", "search_zeek_http", "search_file_changes", "search_process_events",
    "search_file_access", "search_privilege_events", "search_account_events",
})


_retrieval_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="knowledge")
_retrieval_slot = BoundedSemaphore(1)


def _retrieve(args):
    from rag.query import smart_retrieve
    return smart_retrieve(args.question, top_k=args.top_k, doc_type=args.corpus, strict_corpus=True)


class InvestigationInputs:
    """Construct only from backend grants. An authorized incident includes its saved dossier."""

    def __init__(self, event_store, audit, *, incident_id, agent_id, allowed_tools, knowledge_corpora=None):
        allowed = frozenset(allowed_tools)
        if allowed.difference(MODELS, {"search_knowledge"}):
            raise ValueError("Unknown tool in backend grant")
        with audit.connect() as db:
            row = db.execute("SELECT alert_id,summary FROM investigations WHERE id=?", (incident_id,)).fetchone()
        alert = event_store.get(row["alert_id"]) if row else None
        if (not alert or not agent_id or (alert.get("agent") or {}).get("id") != agent_id
                or alert.get("id") != row["alert_id"]):
            raise PermissionError("Incident unavailable in authorized agent scope")
        self.limits = Limits.model_validate(json.loads(row["summary"])["limits"])
        self._tools = LocalTools(event_store, audit, incident_id, alert, seconds=self.limits.tool_seconds,
                                 allowed_tools=allowed.intersection(MODELS))
        self._registry = tool_registry(allowed, KnowledgeQuestion)
        self._knowledge_corpora = tuple(knowledge_corpora) if knowledge_corpora is not None else ('mitre','cve','playbooks')
        if not self._knowledge_corpora or set(self._knowledge_corpora) - {'mitre','cve','playbooks'}:
            raise ValueError('Invalid knowledge corpus grant')
        if 'search_knowledge' in self._registry:
            self._registry['search_knowledge']['parameters']['properties']['corpus']['enum'] = list(self._knowledge_corpora)

    def incident_context(self):
        tools = self._tools
        alert = tools.alert
        raw = alert.get("raw_event")
        zeek = alert.get("zeek_data") or {}
        entities = {k: alert[k] for k in ("agent", "src_ip", "dst_ip", "username", "process", "file_path")
                    if alert.get(k) is not None}
        for key in ("query", "host", "uid"):
            if zeek.get(key) is not None:
                entities[key] = zeek[key]
        facts = {k: alert[k] for k in ("timestamp", "received_at", "rule", "mitre", "event_id", "src_port", "dst_port", "file_event")
                 if alert.get(k) is not None}
        if zeek:
            facts["zeek_data"] = zeek
        counts = tools.audit.counts(tools.incident_id)
        remaining = {key: None if self.limits.progress_mode else max(0, limit - counts.get(key, 0))
                     for key, limit in (("model", self.limits.model_calls), ("tool", self.limits.tool_calls))}
        return {"incident_id": tools.incident_id, "alert_id": alert["id"], "raw_alert": deepcopy(raw),
                "source": {"transport": alert.get("source"), "product": alert.get("source_product") or alert.get("source"),
                           "log_type": alert.get("log_type") or (raw or {}).get("location")},
                "observed_facts": deepcopy(facts), "entities": deepcopy(entities), "scope": tools.envelope("ok")["scope"],
                "limits": self.limits.model_dump(), "remaining_calls": remaining}

    def catalog(self):
        tools = self._tools
        return data_catalog(tools.store.path, tools.envelope("ok")["scope"], self.limits.tool_seconds)

    def registry(self):
        """Full backend metadata, including authoritative parameter constraints."""
        return deepcopy(self._registry)

    def planning_sources(self):
        catalog = self.catalog()
        granted = {entry["source"] for entry in self._registry.values()}
        sources = {name: row["status"] for name, row in catalog["sources"].items() if name in granted}
        if "event_store" in granted:
            sources["event_store"] = "retained_alert"
        return sources

    def task_tools(self):
        """The scoped LocalTools instance shared by every read in this incident."""
        return self._tools

    def task_evidence(self, refs):
        return self._evidence(refs)[0] if refs else []

    def search_knowledge(self, arguments, *, timeout=None, call_id=None, audit_args=None):
        if "search_knowledge" not in self._registry:
            raise PermissionError("Knowledge retrieval outside grant")
        args = KnowledgeQuestion.model_validate(arguments)
        if args.corpus not in self._knowledge_corpora:
            raise PermissionError("Knowledge corpus outside the current grant")
        tools = self._tools
        return tools.audit.call(tools.incident_id, call_id or "knowledge-" + uuid4().hex, "tool", "search_knowledge",
                                args.model_dump() if audit_args is None else audit_args,
                                None if self.limits.progress_mode else self.limits.tool_calls,
                                lambda: self._knowledge_results(args, timeout))

    def _knowledge_results(self, args, timeout):
        response = {"kind": "untrusted_reference", "items": []}
        if not _retrieval_slot.acquire(blocking=False):
            return {**response, "status": "unavailable", "reason": "retrieval_busy"}
        try:
            future = _retrieval_pool.submit(_retrieve, args)
        except RuntimeError:
            _retrieval_slot.release()
            return {**response, "status": "unavailable", "reason": "retrieval_worker_unavailable"}
        future.add_done_callback(lambda _: _retrieval_slot.release())
        try:
            result = future.result(timeout=min(timeout, self.limits.tool_seconds) if timeout is not None else self.limits.tool_seconds)
        except TimeoutError:
            return {**response, "status": "unavailable", "reason": "retrieval_timeout"}
        except Exception:
            return {**response, "status": "unavailable", "reason": "knowledge_source_unavailable"}
        if result.get("error"):
            return {**response, "status": "unavailable", "reason": "knowledge_source_unavailable"}
        matches = list(zip(result["ids"], result["documents"], result["metadatas"], strict=True))[:args.top_k]
        if any(meta.get("type") != args.corpus for _, _, meta in matches):
            raise ValueError("Retriever returned a document outside the selected corpus")
        tools = self._tools
        for doc_id, text, meta in matches:
            citation = {k: meta[k] for k in ("type", "source", "chunk_idx", "tech_id", "cve_id") if k in meta}
            payload = {"source": "local-knowledge-base", "text": bounded(text, text=600), "metadata": citation}
            ref = tools.audit.add_evidence(tools.incident_id, "v2:" + doc_id, "guidance", payload, "search_knowledge", args.model_dump())
            response["items"].append({"guidance_id": ref, "document_id": doc_id, **payload})
        return {**response, "status": "ok" if response["items"] else "empty"}

    def _evidence(self, refs):
        """Bound reads to this dossier; explicit references must all resolve here."""
        if isinstance(refs, (str, bytes)) or len(refs) > 12 or any(not isinstance(x, str) or len(x) > 128 for x in refs):
            raise ValueError("Expected at most 12 evidence references")
        tools = self._tools
        with tools.audit.connect() as db:
            if refs:
                marks = ",".join("?" for _ in refs)
                rows = db.execute(f"SELECT id,payload FROM evidence WHERE incident_id=? AND id IN ({marks})",
                                  (tools.incident_id, *refs))
                by_id = {row["id"]: row["payload"] for row in rows}
                if set(refs) != by_id.keys():
                    raise PermissionError("Evidence unavailable in this incident")
                return [json.loads(by_id[key]) for key in dict.fromkeys(refs)], False
            rows = db.execute("SELECT payload FROM evidence WHERE incident_id=? ORDER BY event_time DESC,id LIMIT 13",
                              (tools.incident_id,)).fetchall()
            return [json.loads(row[0]) for row in rows[:12]], len(rows) > 12
