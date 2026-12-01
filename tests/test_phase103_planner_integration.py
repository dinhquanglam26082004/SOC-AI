"""Exercise production InvestigationPlanning with a mock Ollama response."""
import copy
import json
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch
from agents.investigation_planning import InvestigationPlanning


def output():
    return {'triage':{'facts':[{'value':'Cảnh báo PID 6778','origin':'alert'}],'entities':[{'value':'6778','origin':'alert'}],
          'hypotheses':[{'id':'H1','kind':'malicious','explanation':'Che giấu tiến trình','origins':['alert']},{'id':'H2','kind':'benign','explanation':'Cảnh báo sai','origins':['alert']}],
          'gaps':[{'id':'G1','question':'PID bị che giấu thực sự?','hypotheses':['H1','H2']}],'queries':[]},
          'plan':{'objective':'Xác minh dấu hiệu che giấu','tasks':[{'id':'T1','objective':'Xác minh PID','question':'PID bị che giấu thực sự?',
          'gap':'G1','hypotheses':['H1','H2'],'rationale':'Cần chứng cứ độc lập','origins':['alert','G1'],
          'required_evidence':['Endpoint snapshot'],'candidate_sources':['rootcheck'],'priority':'high','dependencies':[],
          'completion_criteria':'Xác minh hoặc bác bỏ bằng snapshot'}],'limitations':[]}}


class Inputs:
    limits=NS(seconds=300,model_calls=8,tool_calls=12,repair_calls=1)
    def __init__(self):self.stages=[];self.submissions=[]
    def registry(self):return {'search_rootkit_evidence':{'source':'rootcheck','capability':'Inspect rootcheck records'}}
    def planning_sources(self):return {'rootcheck':'observed','auth':'missing'}
    def incident_context(self):return {'remaining_calls':{'model':8,'tool':12},'source':{'log_type':'rootcheck'}}
    def model_context(self,*args,**kwargs):return json.dumps({'tools':[],'evidence':[{'evidence_id':'EV-1','kind':'trigger'}]})
    def audit_model(self,stage,messages,callback):self.stages.append(stage);return callback()
    def task_queue(self):return self
    def submit(self,plan,triage,refs,expected_version):
        self.submissions.append((plan,triage,refs,expected_version));return {'source_status':self.planning_sources()}


class PlanningIntegration(unittest.TestCase):
    def execute(self, replies, mode='one_pass'):
        inp=Inputs();messages=[];schemas=[];responses=iter(replies)
        def client(msg,*,schema,timeout):
            messages.append(msg);schemas.append(schema)
            return {'message':{'content':json.dumps(next(responses),ensure_ascii=False)},'done_reason':'stop','eval_count':600}
        with patch.dict('os.environ',{'SOC_AI_V2_PLANNING_MODE':mode}):
            result=InvestigationPlanning(inp,client=client).run(enqueue=True,lean=True)
        return result,inp,messages,schemas

    def test_one_call_and_one_atomic_submission(self):
        result,inp,msg,schema=self.execute([output()]);self.assertEqual(result['status'],'ok')
        self.assertEqual(inp.stages,['triage_planner']);self.assertEqual(len(inp.submissions),1)
        self.assertEqual(schema[0]['$defs']['TriageResult']['properties']['queries']['maxItems'],0)
        self.assertEqual(schema[0]['$defs']['InvestigationTask']['properties']['candidate_sources']['items']['enum'],['rootcheck'])

    def test_duplicate_task_repair_once_and_no_invalid_queue_write(self):
        bad=output();t=copy.deepcopy(bad['plan']['tasks'][0]);t['id']='T2';bad['plan']['tasks'].append(t)
        result,inp,msg,_=self.execute([bad,output()]);self.assertEqual(result['status'],'ok');self.assertEqual(len(inp.submissions),1)
        self.assertEqual(inp.stages,['triage_planner','triage_planner']);self.assertIn('validation_errors',json.loads(msg[1][1]['content']))

    def test_invalid_source_fail_closed_after_one_repair(self):
        bad=output();bad['plan']['tasks'][0]['candidate_sources']=['auth']
        result,inp,_,_=self.execute([bad,bad]);self.assertEqual(result['status'],'failed');self.assertEqual(len(inp.submissions),0)
        self.assertEqual(len(inp.stages),2)

    def test_two_pass_compatibility(self):
        val=output();result,inp,_,_=self.execute([val['triage'],val['plan']],mode='two_pass')
        self.assertEqual(result['status'],'ok');self.assertEqual(inp.stages,['triage','planner']);self.assertEqual(len(inp.submissions),1)

if __name__=='__main__':unittest.main()
