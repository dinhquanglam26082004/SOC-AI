"""A query's aggregate result stays visible, and replayed cache hits are not progress."""
from agents.investigation_evidence_rank import condensed_aggregate, compact_fact, pack_ranked, size
from agents.investigation_query_memory import batch_has_gain, recent_queries

SCOPE = {"agent_id": "001", "since": "2026-12-02T09:03:41Z", "until": "2026-12-02T09:33:41Z"}


def trigger():
    return {"evidence_id": "EV-trigger", "evidence_type": "trigger", "event_time": "2026-12-02T09:21:47Z",
            "source_record_id": "alert", "data": {"agent": {"id": "001"}, "src_ip": "192.168.44.1",
            "username": "victim", "rule": {"id": "5763", "description": "sshd brute force"},
            "full_log": "sshd: Failed password for victim from 192.168.44.1 port 52000 ssh2"}}


def raw(n):
    return {"evidence_id": f"EV-raw-{n}", "evidence_type": "observed", "event_time": f"2026-12-02T09:1{n}:00Z",
            "source_record_id": f"r{n}", "data": {"agent": {"id": "001"}, "src_ip": "192.168.44.1",
            "username": "victim", "auth_outcome": "failure", "rule": {"id": "5760", "description": "sshd failed"},
            "full_log": f"sshd[{n}]: Failed password for victim from 192.168.44.1 port 5200{n} ssh2"}}


def aggregate():
    group = {"agent_id": "001", "username": "victim", "source_ip": "192.168.44.1", "failure_count": 8,
             "failure_record_count": 12, "success_count": 1, "success_record_count": 1,
             "unclassified_failure_record_count": 4, "unclassified_success_record_count": 0, "unknown_count": 0,
             "failure_before_success": True, "first_failure": "2026-12-02T09:17:05Z",
             "last_success": "2026-12-02T09:21:47Z"}
    quiet = {**group, "source_ip": None, "failure_count": 0, "failure_record_count": 0,
             "unclassified_failure_record_count": 0, "failure_before_success": False}
    return {"evidence_id": "EV-summary", "evidence_type": "aggregate", "event_time": "2026-12-02T09:33:41Z",
            "source_record_id": "v2:auth", "data": {"source": "search_auth_events", "authentication_summary": {
                "scope": {**SCOPE, "username": "victim"}, "groups": [quiet, group], "groups_truncated": False,
                "count_unit": "Confirmed protocol-level authentication attempts; related records are counted separately.",
                "counts_scope": "Exact for included agent/user/source-IP groups in retained data; not collection completeness.",
                "interpretation": "Attempt totals include only explicit sshd auth-result lines. Failure followed by "
                                  "success does not establish unauthorized access or compromise."}}}


def test_condensed_aggregate_keeps_identity_and_flags_omitted_zeros():
    item = condensed_aggregate(aggregate())
    assert size(item) < size(compact_fact(aggregate()))
    summary = item["data"]["authentication_summary"]
    busy = summary["groups"][1]
    assert busy["username"] == "victim" and busy["failure_count"] == 8 and busy["failure_before_success"] is True
    assert "failure_count" not in summary["groups"][0]  # zero omitted ...
    assert item["data"]["zero_or_false_fields_omitted"] is True  # ... and the model is told so


def test_aggregate_takes_its_place_before_raw_records_when_space_is_short():
    evidence = [trigger(), aggregate(), *(raw(n) for n in range(6))]
    full = size(compact_fact(aggregate()))
    allowance = size(compact_fact(trigger())) + size(condensed_aggregate(aggregate())) + 420
    assert allowance < full + size(compact_fact(trigger())) + 300  # the full compact form cannot fit
    packed = pack_ranked(evidence, allowance, question="Có các nỗ lực truy cập trước đó không?")
    shown = {e["evidence_id"]: e for e in packed["evidence"]}
    assert "EV-summary" in shown and shown["EV-summary"]["data"].get("zero_or_false_fields_omitted")


def test_cache_hit_with_reshaped_observations_is_not_progress():
    first = {"actions": [{"tool": "search_auth_events", "status": "ok", "arguments": {"username": "victim"},
                          "evidence_ids": ["EV-raw-1", "EV-summary"],
                          "observations": {"aggregate_evidence_id": "EV-summary", "groups": [{"username": "victim"}]}}]}
    replay = {"actions": [{**first["actions"][0], "cache_hit": True,
                           "observations": {"aggregate_evidence_id": "EV-summary",
                                            "groups": [{"failure_before_success": True}]}}]}
    assert not batch_has_gain(replay, [first])
    executed = {"actions": [{**replay["actions"][0], "cache_hit": False}]}
    assert batch_has_gain(executed, [first])  # a re-executed query with a changed result still counts


def test_prior_queries_point_to_the_summarized_result():
    class Audit:
        def connect(self):
            import json, sqlite3
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE calls(incident_id,kind,state,started,id,result)")
            batch = {"task_id": "T1", "actions": [{"tool": "search_auth_events", "status": "ok", "returned_count": 14,
                     "arguments": {**SCOPE, "username": "victim", "limit": 20},
                     "observations": {"aggregate_evidence_id": "EV-summary"}}]}
            db.execute("INSERT INTO calls VALUES('INV','task_batch','completed',1,'b1',?)", (json.dumps(batch),))
            return db
    history = recent_queries(Audit(), "INV", {"id": "T1"}, SCOPE)
    assert history[0]["result_id"] == "EV-summary" and history[0]["count"] == 14


def test_replayed_query_with_its_summary_already_shown_does_not_justify_another_round():
    from agents.investigation_query_memory import review_gain
    first = {"actions": [{"tool": "search_auth_events", "status": "ok", "arguments": {"username": "victim"},
                          "evidence_ids": ["EV-a", "EV-b", "EV-summary"],
                          "observations": {"aggregate_evidence_id": "EV-summary"}}]}
    replay = {"actions": [{**first["actions"][0], "cache_hit": True}]}
    assert not review_gain(replay, [first], visible_refs=["EV-a", "EV-summary"])
    assert review_gain(replay, [first], visible_refs=["EV-a"])  # summary unseen: one more look is useful
    fresh = {"actions": [{**first["actions"][0], "cache_hit": False, "evidence_ids": ["EV-a", "EV-d"]}]}
    assert review_gain(fresh, [first], visible_refs=["EV-a"])
