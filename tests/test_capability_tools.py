"""Regression tests for capability selection. No GPU or network required.
Run in the patched SOC-AI repo. Uses actual context builder, tool schemas and SQL readers.
"""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

from agents.investigation_tools import CAPABILITIES, DESCRIPTIONS, MODELS, LocalTools, definitions
from agents.investigation_catalog import tool_registry
from agents.investigation_inputs import KnowledgeQuestion
from agents.investigation_investigator import (AdaptiveInvestigator, offered_registry, initial_read_tools,
    _format, size, ASSESS_SYSTEM, ACQUIRE_SYSTEM)
from agents.investigation_query_memory import effective_arguments
from agents.investigation_executor import TaskAction, TaskToolExecutor
from agents.investigation_profiles import tools_for, baseline_calls, context_hint
from agents.rootkit_evidence import search
from agents.zeek_flow_summary import summarize

START='2026-11-27T06:05:35.467000Z'; MID='2026-11-27T06:20:35.467000Z'; END='2026-11-27T06:35:35.467000Z'
SCOPE={'agent_id':'002','since':START,'until':END}
REGISTRY=tool_registry(set(MODELS)|{'search_knowledge'}, KnowledgeQuestion)
MENU=set(REGISTRY)-{'get_alert'}

def ev(num, kind, data):
    return {'evidence_id':f'EV-{num:024x}', 'evidence_type':kind,'source_record_id':f's{num}',
            'event_time':MID,'data':{'agent':{'id':'002'},**data}}

class MenuTests(unittest.TestCase):
    def test_single_registry(self):
        self.assertEqual(set(CAPABILITIES),set(MODELS)|{'search_knowledge'})
        for item in definitions():
            f=item['function'];self.assertEqual(f['description'],DESCRIPTIONS[f['name']])
        for name,(source,cap,limits) in CAPABILITIES.items():
            self.assertEqual(REGISTRY[name]['capability'],cap)
            self.assertEqual(REGISTRY[name]['limits'],limits)
            self.assertNotRegex(DESCRIPTIONS[name],r'(?i)rule\s*\d')

    def test_full_schema_and_legacy_menu(self):
        task={'id':'T1','hypotheses':['H1']}
        offered=offered_registry(REGISTRY)
        for assess in (False,True):
            schema=_format(task,offered,assess=assess,visible_refs=['EV-'+'0'*24])
            root=schema['anyOf'][0] if assess else schema
            variants=root['properties']['actions']['items']['anyOf']
            self.assertEqual({v['properties']['tool']['const'] for v in variants},MENU)
            for v in variants:
                self.assertIn('properties',v['properties']['arguments'])
        for rid in ('521','2502','100181','100142','99999'):
            alert={'rule':{'id':rid}}
            self.assertEqual(set(tools_for(alert,list(MODELS))),set(MODELS)-{'get_alert'})
            self.assertEqual(baseline_calls(alert,START,END),[])
            self.assertIsNone(context_hint(alert))

    def context(self, rule, candidate, observed=False, source_status='observed'):
        trigger=ev(1,'trigger',{'rule':{'id':rule,'description':'Possible hidden process or authentication anomaly'},
            'full_log':'Detector observation: PID 6778 could not be enumerated.'})
        evidence=[trigger]
        if observed:
            evidence.append(ev(2,'observed',{'kernel_module_activity':{'module_name':'diamorphine','success':True,'command':'insmod diamorphine.ko'},'rule':{'id':'100200'}}))
        task={'id':'T1','objective':'Xác minh quan sát của cảnh báo','question':'Tiến trình 6778 có thực sự bị che giấu không?',
              'candidate_sources':[candidate],'required_evidence':['Quan sát tiến trình và hoạt động liên quan'],
              'completion_criteria':'Có quan sát trực tiếp để hỗ trợ hoặc bác bỏ giả thuyết.','hypotheses':['H1','H2'], 'gap':'G1','origins':['alert']}
        plan={'incident_id':'I1','plan_version':1,'triage':{'hypotheses':[
            {'id':'H1','kind':'malicious','explanation':'Có hoạt động độc hại.','origins':['alert']},
            {'id':'H2','kind':'benign','explanation':'Có thể do hoạt động hợp lệ.','origins':['alert']}],
            'gaps':[{'id':'G1','question':task['question']}]}}
        audit=Mock();audit.evidence.return_value=evidence
        from unittest.mock import MagicMock
        conn=MagicMock();conn.__enter__.return_value.execute.return_value.fetchone.return_value=None
        audit.connect.return_value=conn
        inputs=NS(task_tools=lambda:NS(audit=audit),task_queue=lambda:None,registry=lambda:REGISTRY,
                  planning_sources=lambda:{entry['source']:source_status for entry in REGISTRY.values()},
                  incident_context=lambda:{'scope':SCOPE,'remaining_calls':{'tool':12}},
                  context_bytes_per_token=1.5,limits=NS(context_chars=10000))
        inv=AdaptiveInvestigator(inputs,client=Mock())
        history=[{'tool':'search_privilege_events','args':{'limit':20},'status':'truncated','count':20,'task':'T1','partial':True}] if observed else []
        with patch.dict(os.environ,{'OLLAMA_NUM_CTX':'4096','OLLAMA_NUM_PREDICT':'1536'}), \
             patch('agents.investigation_investigator.recent_queries',return_value=history), \
             patch('agents.investigation_investigator.incident_batches',return_value=[]):
            packet,tools=inv._context(task,plan,[],assess=True)
        return packet,tools

    def test_actual_context_does_not_route_by_rule_or_candidate(self):
        for rid,candidate,status in [('521','rootcheck','observed'),('2502','auth','observed'),('99999','zeek.dns','unknown')]:
            packet,tools=self.context(rid,candidate,source_status=status)
            self.assertEqual(set(tools),MENU)
            self.assertEqual(set(packet['tools']),MENU)
            self.assertNotIn('candidate_sources',packet['task'])
            self.assertTrue(packet['evidence'])
            prompt=ACQUIRE_SYSTEM if packet['task'].get('acquisition_required') else ASSESS_SYSTEM
            self.assertLessEqual(size(packet)+len(prompt.encode())+160,3456)
        self.assertTrue(self.context('521','rootcheck')[0]['task']['acquisition_required'])

    def test_observation_and_query_memory_fit_with_full_menu(self):
        packet,tools=self.context('521','rootcheck',observed=True)
        self.assertEqual(set(tools),MENU)
        self.assertFalse(packet['task'].get('acquisition_required'))
        self.assertTrue(any(e['kind']=='observed' for e in packet['evidence']))
        self.assertEqual(packet['task']['prior_queries'][0]['tool'],'search_privilege_events')

    def test_initial_gate_is_not_a_source_router(self):
        offered=offered_registry(REGISTRY);sources={'rootcheck':'observed','auth':'observed'}
        t={'id':'T1','candidate_sources':['rootcheck']}
        first=initial_read_tools(t,offered,REGISTRY,sources,[ev(1,'trigger',{})],[],12)
        self.assertIn('search_auth_events',first);self.assertIn('search_rootkit_evidence',first)
        self.assertEqual(initial_read_tools(t,offered,REGISTRY,sources,[ev(1,'trigger',{})],
                         [{'actions':[{'tool':'search_auth_events','status':'empty'}]}],12),{})

class ScopedToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/'events.db'
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript('''CREATE TABLE investigation_event_index(id TEXT PRIMARY KEY,event_time TEXT,agent_id TEXT,src_ip TEXT,dst_ip TEXT,category TEXT);
                CREATE TABLE events(id TEXT PRIMARY KEY,payload TEXT);
                CREATE TABLE zeek_logs(id TEXT PRIMARY KEY,payload TEXT);
                CREATE TABLE log_index(id TEXT PRIMARY KEY,origin TEXT,log_type TEXT,kind TEXT);''')
        self.alert={'id':'trigger','rule':{'id':'2502','groups':['authentication_failed']},'timestamp':MID,
                    'agent':{'id':'002','ip':'192.0.2.1'},'src_ip':'192.0.2.1','dst_ip':'192.0.2.2','dst_port':22}
    def add(self, id, agent, stamp, category, payload, src=None,dst=None):
        record={'id':id,'timestamp':stamp,'agent':{'id':agent},**payload}
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute('INSERT INTO investigation_event_index VALUES(?,?,?,?,?,?)',(id,stamp,agent,src,dst,category))
            table='zeek_logs' if category=='network' else 'events'
            db.execute(f'INSERT INTO {table} VALUES(?,?)',(id,json.dumps(record)))
            db.execute('INSERT INTO log_index VALUES(?,?,?,?)',(id,'zeek' if category=='network' else 'wazuh','conn' if category=='network' else 'rootcheck','telemetry'))
    def test_kernel_cross_alert_and_pid_scope(self):
        event={'rule':{'id':'100200'},'raw_event':{'full_log':'module operation'}}
        self.add('kernel','002',MID,'endpoint',event)
        self.add('other','003',MID,'endpoint',event)
        self.add('later','002','2026-11-29T06:20:35.467000Z','endpoint',event)
        for pid in (None,2222):
            result=search(self.db,'002',START,END,self.alert,pid=pid,limit=20)
            self.assertEqual(result['status'],'ok')
            self.assertEqual([e['id'] for e in result['records']],['kernel'])
            self.assertEqual(result['target_pid'],pid)
        with self.assertRaises(ValueError):search(self.db,'002',START,END,self.alert,pid=-1)
        tools=LocalTools(NS(path=self.db),Mock(),'I1',self.alert)
        with patch.object(tools,'collect',return_value={'status':'ok','items':[{'evidence_id':'E1'}]}):
            self.assertEqual(tools.execute('search_rootkit_evidence',{'pid':2222})['status'],'ok')
    def test_pid_cache_default_and_explicit(self):
        with patch('agents.rootkit_evidence.extract_pid',return_value=6778):
            base=effective_arguments('search_rootkit_evidence',{'pid':None,'ip':None},self.alert)
            self.assertEqual(base,effective_arguments('search_rootkit_evidence',{'pid':6778,'ip':None},self.alert))
            self.assertNotEqual(base,effective_arguments('search_rootkit_evidence',{'pid':6780,'ip':None},self.alert))
    def test_flow_executor_checks_observed_ip_before_dispatch(self):
        audit=Mock();audit.evidence.return_value=[ev(5,'observed',{'src_ip':'192.0.2.9','dst_ip':'192.0.2.2'})]
        tools=LocalTools(NS(path=self.db),audit,'I1',self.alert)
        executor=NS(allowed_tools=set(MODELS),tools=tools,inputs=NS())
        args={'src_ip':'192.0.2.9','dst_ip':'192.0.2.2','dst_port':443,'since':START,'until':END}
        def action(arguments):
            return TaskAction(id='A1',task_id='T1',tool='summarize_zeek_flows',arguments=arguments,
                question='Kiểm tra kết nối',rationale='Kiểm tra lưu lượng',hypothesis_ids=['H1'],depends_on=[])
        self.assertEqual(TaskToolExecutor._prepare(executor,action(args),{})['dst_port'],443)
        with self.assertRaises(ValueError):
            TaskToolExecutor._prepare(executor,action({**args,'src_ip':'192.0.2.100'}),{})

    def test_flow_nontrigger_tuple_and_agent_scope(self):
        payload={'dst_port':443,'zeek_data':{'proto':'tcp','uid':'u','orig_pkts':2,'resp_pkts':1,'orig_ip_bytes':100,'resp_ip_bytes':60},'raw_event':{'full_log':'flow'}}
        self.add('flow','002',MID,'network',payload,'192.0.2.9','192.0.2.2')
        self.add('other-agent','003',MID,'network',payload,'192.0.2.9','192.0.2.2')
        args={'src_ip':'192.0.2.9','dst_ip':'192.0.2.2','dst_port':443,'since':START,'until':END}
        approved={'192.0.2.9','192.0.2.2'}
        result=summarize(self.db,'002',self.alert,args,START,END,2,allowed_ips=approved)
        self.assertEqual(result['status'],'ok');self.assertEqual(result['summary']['matched_records'],1)
        self.assertEqual(summarize(self.db,'002',self.alert,args,START,END,2,allowed_ips={'192.0.2.2'})['status'],'error')
        self.assertEqual(summarize(self.db,'002',self.alert,{**args,'since':'2026-11-26T00:00:00Z'},START,END,2,allowed_ips=approved)['status'],'error')
        self.assertEqual(summarize(self.db,'002',self.alert,{**args,'dst_port':70000},START,END,2,allowed_ips=approved)['status'],'error')

if __name__=='__main__': unittest.main()
