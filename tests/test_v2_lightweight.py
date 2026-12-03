import json
import sqlite3
from agents.investigation_query_memory import scoped_revision
from agents.investigation_findings import decode_task_assessment


def test_scoped_revision_ignores_progress_but_not_telemetry(tmp_path):
    path = tmp_path / 'events.db'
    db = sqlite3.connect(path)
    try:
        db.executescript("""CREATE TABLE investigation_event_index(id TEXT,event_time TEXT,agent_id TEXT);
            CREATE TABLE events(id TEXT,payload TEXT);
            CREATE TABLE zeek_logs(id TEXT,payload TEXT);
            CREATE TABLE log_index(id TEXT,origin TEXT,log_type TEXT,kind TEXT);
            CREATE TABLE authentication_facts(id TEXT,outcome TEXT,attempt_outcome TEXT);""")
        stamp = '2026-11-27T06:05:35Z'
        db.execute('INSERT INTO investigation_event_index VALUES(?,?,?)', ('e1',stamp,'002'))
        db.execute('INSERT INTO events VALUES(?,?)', ('e1',json.dumps({'raw_event':{'command':'id'}})))
        db.commit()
        revision = lambda: scoped_revision(path,'002',stamp,stamp)
        before = revision()
        assert before is not None
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps({'raw_event':{'command':'id'},'ai_progress':{'stage':2}}),'e1'))
        db.commit()
        assert revision() == before
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps({'raw_event':{'command':'whoami'}}),'e1'))
        db.commit()
        assert revision() != before
        assert scoped_revision(path,'002',stamp,stamp,max_rows=0) is None
    finally:
        db.close()


def test_compact_assessment_preserves_explicit_citations():
    import pytest
    page = {'batch_id':'B1','action_id':'A1','page_id':'P1','evidence_ids':['E1','E2'],'guidance_ids':[]}
    packet = {'assessment_format':'compact','pending_results':[page]}
    raw = {'task_id':'T1','result_analysis':[{'interpretation':'Quan sat hai ban ghi.'}],
           'findings':[{'statement':'Quan sat E1','hypothesis_ids':['H1'],'evidence_ids':['E1']}]}
    value = decode_task_assessment(json.dumps(raw), packet)
    assert value.result_analysis[0].evidence_ids == ['E1','E2']
    assert value.findings[0].evidence_ids == ['E1']
    assert value.mitre_assessments == []
    raw['result_analysis'][0]['page_id'] = 'wrong'
    with pytest.raises(ValueError):
        decode_task_assessment(json.dumps(raw), packet)
