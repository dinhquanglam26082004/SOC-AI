"""Runs against the REAL patched TaskToolExecutor in the repository.

Only source IO and audit storage are mocked. Validation, canonicalization,
wave scheduling, fingerprints and cache dispatch use production code.
"""
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

from agents.investigation_executor import TaskAction, TaskDecision, TaskToolExecutor
from agents.investigation_query_memory import scoped_revision

START='2026-11-27T06:05:35.467000Z';END='2026-11-27T06:35:35.467000Z'

class CacheAudit:
    def __init__(self):self.cache={};self.physical=0
    def task_tool_cache(self, incident, key):return self.cache.get((incident,key))
    def call(self, incident, call_id, kind, name, args, maximum, callback):
        self.physical+=1;result=callback()
        if result.get('status') in {'ok','empty','truncated'}:
            self.cache[(incident,args['task_query_fingerprint'])]=(call_id,result)
        return result

class ExecutorIntegration(unittest.TestCase):
    @patch('agents.rootkit_evidence.extract_pid',return_value=6778)
    def test_four_demo_actions_reuse_with_progress_updates_and_refresh_on_new_log(self,_):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'runtime.db'; payload={'rule':{'id':'521'},'raw_event':{'data':{'target_pid':6778}}}
            with closing(sqlite3.connect(path)) as db,db:
                db.executescript('''CREATE TABLE investigation_event_index(id TEXT PRIMARY KEY,event_time TEXT,agent_id TEXT,src_ip TEXT,dst_ip TEXT,username TEXT,category TEXT,log_type TEXT);
                    CREATE TABLE events(id TEXT PRIMARY KEY,payload TEXT);
                    CREATE TABLE zeek_logs(id TEXT PRIMARY KEY,payload TEXT);
                    CREATE TABLE log_index(id TEXT PRIMARY KEY,origin TEXT,log_type TEXT,kind TEXT);
                    CREATE TABLE authentication_facts(id TEXT PRIMARY KEY,outcome TEXT,attempt_outcome TEXT);''')
                db.execute('INSERT INTO investigation_event_index VALUES(?,?,?,?,?,?,?,?)',('base',START,'002',None,None,None,'endpoint','rootcheck'))
                db.execute('INSERT INTO events VALUES(?,?)',('base',json.dumps(payload)))
            self.assertIsNotNone(scoped_revision(path,'002',START,END,rootkit=True))
            audit=CacheAudit()
            class Tools:
                store=None
                agent='002';since=START;until=END;incident_id='I1';alert={'id':'base'};allowed_tools={'search_rootkit_evidence'};retrieve=None
                def normalized_args(self,name,args):return {'agent_id':'002','since':START,'until':END,'limit':20,'pid':None,'ip':None,**args}
                def validate_event_scope(self,args):
                    if args['agent_id']!='002':raise ValueError('scope')
                def execute(self,name,args,timeout=None):return {'status':'ok','items':[{'evidence_id':f'E{i}','evidence_type':'observed'} for i in range(6)],'total_matched':39,'scope':{'agent_id':'002','since':START,'until':END},'truncated':False}
            tools=Tools();tools.store=NS(path=path);tools.audit=audit
            inputs=NS(task_tools=lambda:tools,limits=NS(progress_mode=False,tool_calls=12,tool_seconds=15),incident_context=lambda:{'remaining_calls':{'tool':12-audit.physical}})
            def run(tid,pid):
                action=TaskAction(id='A1',task_id=tid,tool='search_rootkit_evidence',arguments={'pid':pid},question='Kiểm tra tiến trình',rationale='Xác minh dấu hiệu',hypothesis_ids=['H1'],depends_on=[])
                decision=TaskDecision(actions=[action],reason='Xác minh bằng chứng')
                return TaskToolExecutor(inputs,{'plan_version':1},{'id':tid,'hypotheses':['H1'],'lease_until':time.time()+60},{'search_rootkit_evidence'}).execute(decision)[0]
            outputs=[]
            for i,(tid,pid) in enumerate([('T1',6778),('T1',6778),('T2',6778),('T2',None)]):
                with closing(sqlite3.connect(path)) as db,db:
                    db.execute('UPDATE events SET payload=? WHERE id=?',(json.dumps({**payload,'ai_progress':{'stage':str(i)},'investigation':{'node':str(i)}}),'base'))
                outputs.append(run(tid,pid))
            self.assertEqual(audit.physical,1)
            self.assertEqual([o['cache_hit'] for o in outputs],[False,True,True,True])
            self.assertEqual([o['executed'] for o in outputs],[True,False,False,False])
            self.assertTrue(all(o['evidence_ids']==outputs[0]['evidence_ids'] for o in outputs))
            with closing(sqlite3.connect(path)) as db,db:
                db.execute('UPDATE events SET payload=? WHERE id=?',(json.dumps({**payload,'raw_event':{'data':{'target_pid':6778,'new':True}}}),'base'))
            self.assertTrue(run('T2',6778)['executed']);self.assertEqual(audit.physical,2)

if __name__=='__main__':unittest.main()
