"""Run against the real AdaptiveInvestigator.run; mock model, audit and IO only."""
import json
import unittest
from contextlib import nullcontext
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch
from agents import investigation_investigator as mod

class AcquisitionDispatch(unittest.TestCase):
    def run_case(self, actions):
        task={'id':'T1','hypotheses':['H1'],'lease_until':mod.time.time()+300}
        cp={'incident_id':'I1','plan_version':1,'task_id':'T1','claim_token':'claim'}
        view={'task':{'id':'T1','acquisition_required':True},'evidence':[{'kind':'trigger','evidence_id':'EV-0'}]}
        tool='search_rootkit_evidence'
        tools={tool:{'parameters':{'type':'object','properties':{'pid':{'type':'integer'}},'additionalProperties':False}}}
        audit=Mock();audit.lease.return_value=nullcontext();audit.completed_call.return_value=None
        audit.call.side_effect=lambda incident, call_id, kind, name, args, maximum, cb: cb()
        queue=Mock();queue.resume.return_value=task;queue.snapshot.return_value={'incident_id':'I1','plan_version':1}
        inputs=NS(task_queue=lambda:queue,task_tools=lambda:NS(audit=audit),limits=NS(progress_mode=False,model_calls=10))
        board=Mock();board.task_projection.return_value={'evidence':[]}
        executor=Mock();executor.batch_id='B1';executor.remaining.return_value=100;executor.tools.store.path='unused.db'
        executor.execute.return_value=[{'status':'ok','executed':True,'cache_hit':False,'query_seconds':0.01,'evidence_ids':['EV-1']}]
        client=Mock(return_value={'message':{'content':json.dumps({'actions':actions,'reason':'Xac minh'})},'done_reason':'stop'})
        investigator=mod.AdaptiveInvestigator(inputs,client=client)
        with patch.object(investigator,'_context',return_value=(view,tools)),patch.object(mod,'FindingsBoard',return_value=board),patch.object(mod,'TaskToolExecutor',return_value=executor),patch.object(mod,'event_revision',return_value=['test']):
            result=investigator.run(cp,assess=True)
        return result,client,executor,board

    def test_valid_initial_read_dispatches_without_trigger_only_assessment(self):
        action={'id':'A1','task_id':'T1','tool':'search_rootkit_evidence','arguments':{'pid':6778},'question':'Xac minh PID','rationale':'Can telemetry','hypothesis_ids':['H1'],'depends_on':[]}
        result,client,executor,board=self.run_case([action])
        self.assertEqual(result['status'],'ok');self.assertEqual(result['metrics']['tool_calls'],1)
        self.assertEqual(client.call_args.kwargs['schema']['properties']['actions']['minItems'],1)
        self.assertNotIn('assessment',client.call_args.kwargs['schema']['properties'])
        executor.execute.assert_called_once();board.record_assessment.assert_not_called();board.ingest_batch.assert_called_once()

    def test_empty_action_does_not_pass_or_dispatch(self):
        result,client,executor,board=self.run_case([])
        self.assertEqual(result['status'],'failed');self.assertEqual(result['error'],'invalid_task_decision')
        executor.execute.assert_not_called();board.record_assessment.assert_not_called();board.ingest_batch.assert_called_once()

if __name__=='__main__':unittest.main()
