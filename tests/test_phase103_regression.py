"""Phase 10.3 deterministic regressions; no model, GPU or network required."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

from agents.investigation_query_memory import (scoped_revision, source_payload,
    validate_temporal_arguments, effective_arguments)
from agents.investigation_workflow_v3 import inference_threshold

START='2026-11-27T06:05:35.467000Z'
END='2026-11-27T06:35:35.467000Z'


def action(refs=('E1','E2'), **kw):
    return dict(tool='search_rootkit_evidence',arguments={'pid':6778,'limit':20},status='ok',
        evidence_ids=list(refs),guidance_ids=[],observations={'total_matched':39},**kw)


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'runtime.db'
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript('''CREATE TABLE investigation_event_index(id TEXT PRIMARY KEY,event_time TEXT,agent_id TEXT,src_ip TEXT,dst_ip TEXT,username TEXT,category TEXT,log_type TEXT);
            CREATE INDEX idx ON investigation_event_index(agent_id,event_time,id);
            CREATE TABLE events(id TEXT PRIMARY KEY,payload TEXT);
            CREATE TABLE zeek_logs(id TEXT PRIMARY KEY,payload TEXT);
            CREATE TABLE log_index(id TEXT PRIMARY KEY,origin TEXT,log_type TEXT,kind TEXT);
            CREATE TABLE authentication_facts(id TEXT PRIMARY KEY,outcome TEXT,attempt_outcome TEXT);
            CREATE TABLE calls(id TEXT PRIMARY KEY,incident_id TEXT,kind TEXT,state TEXT,started REAL,result TEXT);''')
        self.payload={'rule':{'id':'521'},'raw_event':{'data':{'target_pid':6778,'ai_progress':'source field'}},'agent':{'id':'002'}}
        self.add('base', self.payload)

    def add(self, id, payload, agent='002', stamp=START, category='endpoint'):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT INTO investigation_event_index VALUES(?,?,?,?,?,?,?,?)',(id,stamp,agent,None,None,None,category,'rootcheck'))
            db.execute('INSERT INTO events VALUES(?,?)',(id,json.dumps(payload)))

    def update(self,payload):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE events SET payload=? WHERE id=?',(json.dumps(payload),'base'))

    def stamp(self,**kwargs): return scoped_revision(self.path,'002',START,END,**kwargs)

    def test_exact_demo_progress_updates_do_not_change_revision(self):
        before=self.stamp(rootkit=True);self.assertIsNotNone(before)
        for i,stage in enumerate(('investigating','reviewing','select_task','investigating')):
            self.update({**self.payload,'ai_status':'running','ai_progress':{'stage':stage,'updated_at':i},'investigation':{'node':stage},'_job_generation':1})
            self.assertEqual(before,self.stamp(rootkit=True))
        self.update({**self.payload,'ai_status':'completed','investigation_report':{'verdict':'inconclusive'},'grounded_response':{'status':'none'}})
        self.assertEqual(before,self.stamp(rootkit=True))

    def test_nested_source_fields_and_real_changes_not_ignored(self):
        before=self.stamp(rootkit=True)
        self.update({**self.payload,'raw_event':{'data':{'target_pid':6778,'ai_progress':'changed source'}}})
        self.assertNotEqual(before,self.stamp(rootkit=True))
        self.assertIn('ai_progress',source_payload(json.dumps(self.payload))['raw_event']['data'])

    def test_no_false_hit_after_late_arrival(self):
        before=self.stamp(rootkit=True)
        self.add('late',{'rule':{'id':'100206'},'raw_event':{'data':{'producer':'soc-ai-rootkit-snapshot-v1'}}},stamp='2026-11-27T12:00:00.000000Z')
        after=self.stamp(rootkit=True);self.assertIsNotNone(after);self.assertNotEqual(before,after)

    def test_other_agent_does_not_invalidate(self):
        before=self.stamp(rootkit=True);self.add('other',self.payload,agent='003')
        self.assertEqual(before,self.stamp(rootkit=True))

    def test_bounded_scope_returns_unknown(self):
        self.add('extra',self.payload);self.assertIsNone(self.stamp(max_rows=1))

class ControlTests(unittest.TestCase):
    def test_invalid_dns_scope_rejected_before_dispatch(self):
        args={'domain':'example.com','since':START,'until':END,'baseline_since':'2026-11-26T06:05:35.467000Z','baseline_until':'2026-11-26T06:35:35.467000Z'}
        with self.assertRaises(ValueError): validate_temporal_arguments('compare_dns_baseline',args,START,END)
        mid='2026-11-27T06:20:35.467000Z'
        validate_temporal_arguments('compare_dns_baseline',{'since':mid,'until':END,'baseline_since':START,'baseline_until':mid},START,END)

    def test_real_inference_durations_not_capped_at_60(self):
        self.assertGreater(inference_threshold([100.73,56.59]),100)
        self.assertLess(inference_threshold([37,39]),60)


if __name__=='__main__':unittest.main()
