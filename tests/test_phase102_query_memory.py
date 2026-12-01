"""Regression tests: run with unittest from the SOC-AI repository root."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from agents.investigation_query_memory import (effective_arguments, scoped_revision,
    knowledge_revision, recent_queries, batch_has_gain)

START = '2026-11-27T06:05:35.467000Z'
END = '2026-11-27T06:35:35.467000Z'


def action(tool='search_rootkit_evidence', args=None, refs=('E1',), **kwargs):
    return {'tool':tool, 'arguments':args or {'pid':6778}, 'status':'ok',
            'evidence_ids':list(refs), 'guidance_ids':[], 'observations':{},
            'returned_count':len(refs)} | kwargs


class QueryMemoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)/'events.sqlite3'
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript('''CREATE TABLE investigation_event_index(id TEXT PRIMARY KEY,event_time TEXT,agent_id TEXT,src_ip TEXT,dst_ip TEXT,username TEXT,category TEXT,log_type TEXT);
                CREATE INDEX idx ON investigation_event_index(agent_id,event_time,id);
                CREATE TABLE events(id TEXT PRIMARY KEY,payload TEXT);
                CREATE TABLE zeek_logs(id TEXT PRIMARY KEY,payload TEXT);
                CREATE TABLE log_index(id TEXT PRIMARY KEY,origin TEXT,log_type TEXT,kind TEXT);
                CREATE TABLE authentication_facts(id TEXT PRIMARY KEY,outcome TEXT,attempt_outcome TEXT);
                CREATE TABLE calls(id TEXT PRIMARY KEY,incident_id TEXT,kind TEXT,state TEXT,started REAL,result TEXT);''')
        self.add('base')

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, id, agent='002', stamp=START, category='endpoint', rule='521'):
        payload = json.dumps({'rule':{'id':rule}, 'raw_event':{'data':{'target_pid':6778}}})
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT INTO investigation_event_index VALUES(?,?,?,?,?,?,?,?)', (id,stamp,agent,None,None,None,category,'rootcheck'))
            db.execute('INSERT INTO events VALUES(?,?)',(id,payload))

    def stamp(self, **kwargs):
        return scoped_revision(self.path,'002',START,END,**kwargs)

    @patch('agents.rootkit_evidence.extract_pid', return_value=6778)
    def test_effective_pid_and_scope_only_ip(self, _):
        a = effective_arguments('search_rootkit_evidence',{'pid':None,'ip':None}, {})
        b = effective_arguments('search_rootkit_evidence',{'pid':6778,'ip':'10.0.0.1'}, {})
        self.assertEqual(a,b)
        with self.assertRaises(ValueError):
            effective_arguments('search_rootkit_evidence',{'pid':123}, {})
        self.assertEqual(effective_arguments('search_auth_events',{'ip':'10.0.0.1'},{}),{'ip':'10.0.0.1'})

    def test_other_agent_and_outside_scope_do_not_invalidate(self):
        before = self.stamp()
        self.assertIsNotNone(before)
        self.add('other',agent='003')
        self.add('later',stamp='2026-11-29T06:35:35.467000Z')
        self.assertEqual(before,self.stamp())

    def test_insert_update_delete_in_scope_invalidate(self):
        before = self.stamp()
        self.add('new')
        inserted = self.stamp()
        self.assertNotEqual(before,inserted)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE events SET payload=? WHERE id=?', ('{"changed":true}','new'))
        updated = self.stamp()
        self.assertNotEqual(inserted,updated)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM events WHERE id=?',('new',))
            db.execute('DELETE FROM investigation_event_index WHERE id=?',('new',))
        self.assertEqual(before,self.stamp())

    def test_rootkit_late_arrival_and_unrelated_traffic(self):
        before = self.stamp(rootkit=True)
        self.assertIsNotNone(before)
        self.add('network',category='network')
        self.assertEqual(before,self.stamp(rootkit=True))
        self.add('late',stamp='2026-11-27T12:00:00.000000Z')
        self.assertNotEqual(before,self.stamp(rootkit=True))

    def test_bounded_revision_fails_closed(self):
        self.add('new')
        self.assertIsNone(self.stamp(max_rows=1))
        self.assertIsNone(scoped_revision(self.path.with_name('missing.db'),'002',START,END))

    def test_knowledge_revision_changes(self):
        root = Path(self.tmp.name)/'kb';root.mkdir()
        self.assertIsNone(knowledge_revision(root,'soc','embedding'))
        db = root/'chroma.sqlite3';db.write_bytes(b'one')
        before = knowledge_revision(root,'soc','embedding')
        self.assertIsNotNone(before)
        db.write_bytes(b'new content')
        self.assertNotEqual(before,knowledge_revision(root,'soc','embedding'))

    def test_repeat_is_not_gain_and_new_task_can_assess(self):
        first={'actions':[action()]}
        self.assertTrue(batch_has_gain(first,[]))
        self.assertFalse(batch_has_gain(first,[first]))
        changed={'actions':[action(args={'pid':6778,'limit':100})]}
        self.assertFalse(batch_has_gain(changed,[first]))
        self.assertTrue(batch_has_gain({'actions':[action(refs=('E1','E2'))]},[first]))

    def test_empty_new_coverage_and_changed_aggregate(self):
        empty={'actions':[action(refs=(),status='empty')]}
        self.assertTrue(batch_has_gain(empty,[]))
        self.assertFalse(batch_has_gain(empty,[empty]))
        old={'actions':[action(observations={'total_matched':3})]}
        new={'actions':[action(observations={'total_matched':4})]}
        self.assertTrue(batch_has_gain(new,[old]))

    def test_cross_task_memory_and_no_cross_incident_leak(self):
        class Audit:
            def connect(inner): return closing(sqlite3.connect(self.path))
        with closing(sqlite3.connect(self.path)) as db, db:
            for i,incident,task,pid in [(1,'I1','T1',6778),(2,'I1','T2',6778),(3,'I2','T3',9999)]:
                a=action(args={'pid':pid,'agent_id':'002','since':START,'until':END})
                if task=='T2': a['tool']='search_process_events'
                db.execute('INSERT INTO calls VALUES(?,?,?,?,?,?)',(str(i),incident,'task_batch','completed',i,json.dumps({'task_id':task,'actions':[a]})))
        result = recent_queries(Audit(),'I1',{'id':'T2'},{'agent_id':'002','since':START,'until':END})
        self.assertEqual({a['task'] for a in result},{'T1','T2'})
        self.assertNotIn('9999',json.dumps(result))
        self.assertTrue(all('since' not in a['args'] for a in result))


if __name__ == '__main__':
    unittest.main()
