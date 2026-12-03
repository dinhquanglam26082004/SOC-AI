"""Durable Assessment -> Decision integration over real, isolated SQLite stores."""
import json
from copy import deepcopy

import pytest

from agents.investigation_evidence_rank import compact_fact, pack_ranked, size
from agents.investigation_inputs import InvestigationInputs
from agents.investigation_findings import FindingsBoard, TaskAssessment
from agents.investigation_investigator import AdaptiveInvestigator
from agents.investigation_review import ReviewGate
from agents.investigation_schema import Limits
from agents.investigation_store import InvestigationStore
from agents.investigation_workflow_v2 import AdaptiveWorkflow
from common.event_store import EventStore
from evaluation.run_planner import CASES
from test_investigation_planning import replies, plan, triage
from wazuh_integration.mapper import map_wazuh_alert


@pytest.fixture
def case(tmp_path):
    events = EventStore(tmp_path / 'events.sqlite')
    audit = InvestigationStore(tmp_path / 'audit.sqlite')
    alert, related = map(map_wazuh_alert, CASES['same_rule_login'])
    for record in (alert, related):
        events.accept(record, False)
    incident = audit.create(alert['id'], Limits().model_dump())['id']
    inputs = InvestigationInputs(events, audit, incident_id=incident, agent_id=alert['agent']['id'],
        allowed_tools={'search_auth_events', 'search_file_changes', 'get_event_details',
                       'get_alert', 'search_knowledge'})
    return inputs, audit, events


def action(label, tool='search_auth_events', *, args=None, depends=(), evidence_from=None):
    return {'id': label, 'task_id': 'T1', 'tool': tool, 'arguments': args or {},
            'question': 'Truy vấn bản ghi nào xác minh phiên này?',
            'rationale': 'Đối chiếu bằng chứng đã lưu.', 'hypothesis_ids': ['H1', 'H2'],
            'depends_on': list(depends), 'evidence_from': evidence_from}


def lease(inputs):
    queue = inputs.task_queue()
    queue.submit(plan(), triage(), {'alert'})
    return queue.claim(lease_seconds=180)['checkpoint']


@pytest.fixture
def setup(case, monkeypatch):
    inputs, audit, events = case
    monkeypatch.setenv('OLLAMA_NUM_CTX', '6144')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '1536')
    inputs.limits = Limits(model_calls=10, seconds=900, context_chars=9000)
    inputs.context_bytes_per_token = 1.5
    cp = lease(inputs)
    return inputs, audit, events, cp


def collect(setup, *actions):
    inputs, _, _, cp = setup
    return AdaptiveInvestigator(inputs, client=replies(decision(*(actions or [action('A1')])))).run(cp)


def assessment(packet):
    assert 'tools' not in packet  # no catalog or action schema in this stage
    return {'task_id':packet['task']['id'], 'result_analysis':[
        {**{k:r[k] for k in ('batch_id','action_id','page_id','evidence_ids','guidance_ids')},
         'interpretation':'Đã đối chiếu các bản ghi trong phạm vi truy vấn.',
         'limitations':['Phạm vi truy vấn có giới hạn.']} for r in packet['pending_results']],
        'findings':[], 'hypotheses':[], 'mitre_assessments':[],
        'resolved_questions':[], 'open_questions':[]}


def decision(*actions, outcome='continue'):
    return {'task_id':'T1', 'actions':list(actions), 'reason':'Quyết định dựa trên nhận định đã lưu.',
            'proposed_outcome':outcome, 'outcome_reason':'Chưa đủ dữ liệu xác minh.',
            'completion_evidence_ids':[], 'replan_reason':None, 'replan_evidence_ids':[]}


def drain(setup):
    inputs, _, _, cp = setup
    board = FindingsBoard(inputs)
    investigator = AdaptiveInvestigator(inputs, client=replies(*([assessment]*10)))
    batches = []
    while board.pending_results(1,'T1'):
        result = investigator.run(cp)
        assert result['status']=='ok', result
        batches.append(result)
        assert len(batches)<10
    return batches


def test_material_fields_survive_context_and_oversized_records_are_not_acked(setup):
    inputs, audit, _, cp = setup
    rid = audit.add_evidence(cp['incident_id'], 'structured-1', 'observed',
        {'agent':{'id':'001','name':'ubuntu'}, 'log_type':'audit',
         'process': {f'field{i}':i for i in range(15)} | {'command':'/usr/bin/example --argument', 'exit':0},
         'event_time':'2026-01-01T00:00:00Z'}, 'search_auth_events', {})
    e = next(e for e in audit.evidence(cp['incident_id']) if e['evidence_id']==rid)
    item = compact_fact(e, preserve=True)
    assert item['source_record_id']=='structured-1'
    assert item['data']['agent']['name']=='ubuntu' and item['data']['log_type']=='audit'
    assert item['data']['process']['field14']==14 and item['data']['process']['exit']==0
    packed = pack_ranked([e], 2500, required=[rid])
    assert packed['evidence'][0]==item
    assert not pack_ranked([e], 200, required=[rid])['evidence']
    e['data']['process']['command']='critical argument '*300
    assert not pack_ranked([e], 1400, required=[rid])['evidence']


def test_valid_assessment_survives_invalid_decision(setup):
    inputs, audit, _, cp = setup
    collect(setup)
    accepted = drain(setup)
    board = FindingsBoard(inputs)
    history = board.task_projection(1,'T1')['result_analysis']
    assert history and not board.pending_results(1,'T1')
    bad = decision(action('A1', args={'unexpected':'value'}))
    result = AdaptiveInvestigator(inputs, client=replies(bad)).run(cp)
    assert result['error']=='invalid_decision'
    assert board.task_projection(1,'T1')['result_analysis']==history
    assert not result['actions'] and not board.pending_results(1,'T1')
    assert accepted[0]['assessment']['analyzed_units']


def test_invalid_assessment_repairs_once_then_independent_task_runs(setup):
    inputs, _, _, cp = setup
    # Add an independent task without a PlanPatch (fixture admission only).
    inputs.task_queue().finish(cp,'inconclusive',reason='fixture reset')
    # Use a fresh plan admission in a separate case is unnecessary: retained
    # current task definitions are immutable; add T2 before claiming below.
    with inputs.task_tools().audit.connect() as db:
        row = db.execute('SELECT draft FROM investigation_plans WHERE incident_id=?',(cp['incident_id'],)).fetchone()
        draft=json.loads(row[0]); t2=deepcopy(draft['tasks'][0]); t2['id']='T2'; t2['question']='Independent question'
        draft['tasks'].append(t2)
        db.execute('UPDATE investigation_plans SET draft=? WHERE incident_id=?',(json.dumps(draft),cp['incident_id']))
        row=db.execute('SELECT * FROM investigation_tasks WHERE incident_id=?',(cp['incident_id'],)).fetchone()
        values=dict(row); values.update(task_id='T2',status='pending',reason=None,attempts=0,claim_token=None,lease_until=None)
        db.execute('INSERT INTO investigation_tasks ('+','.join(values)+') VALUES ('+','.join('?' for _ in values)+')',tuple(values.values()))
        db.execute("UPDATE investigation_tasks SET status='pending',reason=NULL WHERE incident_id=? AND task_id='T1'",(cp['incident_id'],))
    cp=inputs.task_queue().claim(lease_seconds=180)['checkpoint']
    setup=inputs, inputs.task_tools().audit, setup[2], cp
    collect(setup)
    def invalid(packet):
        value=assessment(packet); value['result_analysis'][0]['page_id']='invented-page'; return value
    inv=AdaptiveInvestigator(inputs, client=replies(invalid,invalid))
    gate=ReviewGate(inputs)
    first=inv.run(cp)
    assert not first['actions'] and gate.after_batch(cp,first['batch_id'])['route']=='RETRY_TASK'
    second=inv.run(cp)
    assert not second['actions'] and second['recovery']
    assert gate.after_batch(cp,second['batch_id'])['route']=='CONTINUE'
    assert FindingsBoard(inputs).pending_incident()
    assert inputs.task_queue().claim(lease_seconds=180)['checkpoint']['task_id']=='T2'


def test_pages_ack_exact_content_and_omitted_updates_keep_mitre(setup):
    inputs, audit, _, cp=setup
    batch=collect(setup)
    # Exercise record pagination separately from the aggregate-preference path.
    batch['actions'][0]['observations'].pop('aggregate_evidence_id',None)
    extra=audit.add_evidence(cp['incident_id'],'pagination-extra','observed',
        {'full_log':'Independent retained authentication record'},'search_auth_events',{})
    batch['actions'][0]['event_evidence_ids'].append(extra)
    batch['actions'][0]['evidence_ids']=batch['actions'][0]['event_evidence_ids']
    with audit.connect() as db:
        db.execute('UPDATE calls SET result=? WHERE incident_id=? AND id=?',
                   (json.dumps(batch),cp['incident_id'],batch['batch_id']))
        db.execute("DELETE FROM calls WHERE incident_id=? AND kind='findings_batch' AND json_extract(args,'$.batch_id')=?",
                   (cp['incident_id'],batch['batch_id']))
    inv=AdaptiveInvestigator(inputs)
    board=FindingsBoard(inputs)
    board.ingest_batch(batch['batch_id'])
    task=inputs.task_queue().resume(cp); p=inputs.task_queue().snapshot()
    projection=board.task_projection(1,'T1')
    view,_=inv._assessment_context(task,p,projection,page_limit=1)
    assert len(view['evidence'])==1 and view['analysis_has_more']
    reply=assessment(view)
    audit.call(cp['incident_id'],'page-model','model','evidence_assessment',
        {'plan_version':1,'task_id':'T1','messages':[{'role':'user','content':json.dumps(view)}]},None,
        lambda:{'message':{'content':json.dumps(reply)}})
    one=board.record_assessment(1,reply,model_call_id='page-model',visible_evidence_ids=view['allowed_factual_evidence_ids'])
    assert board.record_assessment(1,reply,model_call_id='page-model',visible_evidence_ids=view['allowed_factual_evidence_ids'])==one
    assert len(board.pending_results(1,'T1')[0]['evidence_ids'])==len(projection['pending_results'][0]['evidence_ids'])-1
    assert drain(setup)
    # All update lists really are optional, not mandatory remapping work.
    assert TaskAssessment.model_validate({'task_id':'T1'}).mitre_assessments==[]


@pytest.mark.parametrize('status',['empty','error'])
def test_empty_error_results_receive_metadata_assessment_without_facts(setup,monkeypatch,status):
    inputs, _, _, cp=setup
    monkeypatch.setattr(inputs.task_tools(),'execute',lambda *a,**k:inputs.task_tools().envelope(status,error='source unavailable' if status=='error' else None))
    collect(setup)
    result=drain(setup)[0]
    assert result['assessment']['result_analysis'][0]['evidence_ids']==[]
    assert result['assessment']['result_analysis'][0]['limitations']


def test_same_evidence_id_enriched_is_a_new_pending_unit(setup):
    inputs, audit, _, cp=setup
    batch=collect(setup)
    drain(setup)
    ref=batch['evidence_ids'][0]
    with audit.connect() as db:
        row=db.execute('SELECT payload FROM evidence WHERE incident_id=? AND id=?',(cp['incident_id'],ref)).fetchone()
        payload=json.loads(row[0]); payload['data']['details_requested']=True
        payload['data']['event_details']={'full_log':'Enriched actual event details'}
        db.execute('UPDATE evidence SET payload=? WHERE incident_id=? AND id=?',(json.dumps(payload),cp['incident_id'],ref))
    updated=deepcopy(batch); updated['batch_id']='enrichment-batch'
    updated['actions']=updated['actions'][:1]
    updated['actions'][0].update(evidence_ids=[ref],event_evidence_ids=[ref],tool='get_event_details')
    audit.call(cp['incident_id'],updated['batch_id'],'task_batch','fixture',
        {'task_id':'T1','plan_version':1,'claim_token':cp['claim_token']},None,lambda:updated)
    pending=FindingsBoard(inputs).pending_results(1,'T1')
    assert pending and pending[0]['evidence_ids']==[ref]
    assert 'event_details' in pending[0]['result_units'][0]['evidence']['data']
    assert drain(setup)


def test_resume_after_model_save_does_not_repeat_inference_or_tools(setup,monkeypatch):
    inputs, audit, _, cp=setup
    collect(setup)
    original=FindingsBoard.record_assessment
    def crash(*args,**kwargs):
        value=original(*args,**kwargs)
        raise RuntimeError('simulated process exit after durable assessment')
    monkeypatch.setattr(FindingsBoard,'record_assessment',crash)
    with pytest.raises(RuntimeError):
        AdaptiveInvestigator(inputs,client=replies(assessment)).run(cp)
    monkeypatch.setattr(FindingsBoard,'record_assessment',original)
    assert not FindingsBoard(inputs).pending_results(1,'T1')
    counts=audit.counts(cp['incident_id'])
    final=AdaptiveInvestigator(inputs,client=replies(decision(outcome='inconclusive'))).run(cp)
    assert final['stage']=='decision' and final['status']=='ok',final
    assert audit.counts(cp['incident_id'])['tool']==counts['tool']
    assert audit.counts(cp['incident_id'])['model']==counts['model']+1


def test_budget_reserves_analysis_terminal_decision_and_report(setup):
    inputs, audit, _, cp=setup
    inputs.limits=inputs.limits.model_copy(update={'model_calls':4})
    first=AdaptiveInvestigator(inputs,client=replies(decision(action('A1')))).run(cp)
    assert first['status']=='ok' and first['actions'], first
    gate=ReviewGate(inputs)
    assert gate.collection_stop(cp)=='model_reserved_for_result_analysis'
    assert gate.after_batch(cp,first['batch_id'])['reason']=='pending_analysis'
    assert drain(setup)[0]['stage']=='assessment'
    last=AdaptiveInvestigator(inputs,client=replies(decision(outcome='inconclusive'))).run(cp)
    assert last['status']=='ok',last
    assert audit.counts(cp['incident_id'])['model']==3


def test_pending_is_explicit_in_conclusion_and_cannot_supply_verified_citations(setup):
    inputs, audit, events, cp=setup
    batch=collect(setup)
    # Exercise actual Conclusion with report model disabled by budget.
    flow=object.__new__(AdaptiveWorkflow)
    flow.id=cp['incident_id']; flow.inputs=inputs; flow.audit=audit
    flow.queue=inputs.task_queue(); flow.board=FindingsBoard(inputs)
    flow.tools=inputs.task_tools(); flow.store=events; flow.limits=inputs.limits
    flow.progress=lambda *a:None
    flow._report_data=lambda: (_ for _ in ()).throw(ValueError('no report budget'))
    result=flow._conclude({'stop_reason':'pending_analysis','unresolved':True})
    assert result['report']['pending_analysis'] and result['report']['verdict']=='inconclusive'
    assert result['report']['findings']==[]


def test_content_tampering_cannot_ack_a_page(setup):
    inputs,audit,_,cp=setup
    collect(setup)
    board=FindingsBoard(inputs); inv=AdaptiveInvestigator(inputs)
    view,_=inv._assessment_context(inputs.task_queue().resume(cp),inputs.task_queue().snapshot(),board.task_projection(1,'T1'))
    view['evidence'][0]['data']={'agent':{'id':'001'}}
    value=assessment(view)
    audit.call(cp['incident_id'],'tampered','model','evidence_assessment',
        {'plan_version':1,'task_id':'T1','messages':[{'role':'user','content':json.dumps(view)}]},None,
        lambda:{'message':{'content':json.dumps(value)}})
    with pytest.raises(ValueError,match='Material'):
        board.record_assessment(1,value,model_call_id='tampered',visible_evidence_ids=view['allowed_factual_evidence_ids'])
    assert board.pending_results(1,'T1')


def test_unmentioned_mitre_and_hypotheses_survive_next_page(setup,monkeypatch):
    inputs,audit,_,cp=setup
    collect(setup)
    board=FindingsBoard(inputs)
    context={'status':'ok','version':'test','omitted_ids':0,'techniques':[{'id':'T1110.001', 'strategies':[],
        'omitted_analytics':0,'analytics':[], 'detections':[{'analytic':'AN0001','strategy':'DET0001'}]}]}
    audit.update(cp['incident_id'],{'mitre_context':context})
    monkeypatch.setattr(inputs,'mitre_context',lambda *a,**kw:context)
    def first(packet):
        value=assessment(packet)
        value['mitre_assessments']=[{'technique_id':'T1110.001','status':'inconclusive','supporting':[],
            'refuting':[],'rationale':'Thiếu chuỗi thất bại có tương quan.',
            'analytic_refs':['AN0001'],'missing_observables':['Chuỗi thất bại cùng nguồn.']}]
        value['hypotheses']=[{'hypothesis_id':'H2','status':'inconclusive','supporting':[],
            'refuting':[],'rationale':'Chưa đủ dữ liệu.'}]
        return value
    # Use a compact real-context contract rather than a fake MITRE evidence.
    original=AdaptiveInvestigator._assessment_context
    def task_context(self,*a,**kw):
        view,tools=original(self,*a,**kw); view['mitre_context']=context; return view,tools
    from unittest.mock import patch
    with patch.object(AdaptiveInvestigator,'_assessment_context',task_context):
        result=AdaptiveInvestigator(inputs,client=replies(first)).run(cp)
    assert result['status']=='ok',result
    # Another result supplies no MITRE/hypothesis updates.
    next_batch=collect(setup,action('A1','search_file_changes'))
    drain(setup)
    state=board.task_projection(1,'T1')
    assert state['hypotheses'][0]['status']=='inconclusive'
    assert state['mitre_assessments'][0]['analytic_refs']==['AN0001']
    compact=board.mitre_context([],2000)
    assert compact['techniques'][0]['missing_observables']==['Chuỗi thất bại cùng nguồn.']


def test_repeated_query_requires_new_question_and_rationale(setup):
    inputs,_,_,cp=setup
    collect(setup)
    drain(setup)
    a=action('A1')
    rejected=AdaptiveInvestigator(inputs,client=replies(decision(a))).run(cp)
    assert rejected['error']=='invalid_decision' and not rejected['actions']
    a.update(question='Có cùng tài khoản xuất hiện trong bản ghi nguồn khác không?',
             rationale='Kiểm tra tương quan chưa được trả lời; dùng lại dữ liệu đã lưu.')
    accepted=AdaptiveInvestigator(inputs,client=replies(decision(a))).run(cp)
    assert accepted['status']=='ok',accepted
    assert accepted['actions'][0]['cache_hit']


def test_resume_after_tool_completion_replays_read_without_model_or_tool(setup,monkeypatch):
    inputs,audit,_,cp=setup
    real=audit.call
    def crash(incident,call_id,kind,name,args,maximum,callback):
        if kind=='task_batch':
            raise RuntimeError('crash after tool completion, before task_batch')
        return real(incident,call_id,kind,name,args,maximum,callback)
    monkeypatch.setattr(audit,'call',crash)
    with pytest.raises(RuntimeError):
        AdaptiveInvestigator(inputs,client=replies(decision(action('A1')))).run(cp)
    counts=audit.counts(cp['incident_id'])
    monkeypatch.setattr(audit,'call',real)
    def forbidden(*a,**kw):
        raise AssertionError('Completed inference must not repeat')
    result=AdaptiveInvestigator(inputs,client=forbidden).run(cp)
    assert result['status']=='ok' and result['actions'][0]['cache_hit'],result
    assert audit.counts(cp['incident_id'])['model']==counts['model']
    assert audit.counts(cp['incident_id'])['tool']==counts['tool']


def test_context_failure_has_one_repair_without_infinite_loop(setup,monkeypatch):
    inputs,_,_,cp=setup
    collect(setup)
    inputs.limits=inputs.limits.model_copy(update={'context_chars':700})
    inv=AdaptiveInvestigator(inputs,client=lambda *a,**kw:pytest.fail('No incomplete content may be inferred'))
    gate=ReviewGate(inputs)
    first=inv.run(cp)
    assert first['error']=='analysis_context_unavailable'
    assert gate.after_batch(cp,first['batch_id'])['route']=='RETRY_TASK'
    second=inv.run(cp)
    assert second['batch_id']!=first['batch_id']
    assert gate.after_batch(cp,second['batch_id'])['route']=='CONCLUDE'
    assert FindingsBoard(inputs).pending_incident()


def test_checkpointed_graph_assessment_handoff_and_stage_metrics(case,tmp_path,monkeypatch):
    inputs,audit,events=case
    monkeypatch.setenv('OLLAMA_NUM_CTX','6144')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT','1536')
    with audit.connect() as db:
        alert_id=db.execute('SELECT alert_id FROM investigations WHERE id=?',(inputs.task_tools().incident_id,)).fetchone()[0]
    alert=events.get(alert_id)
    audit.update(inputs.task_tools().incident_id,{},'failed')
    seen=[]
    def client(messages,**kwargs):
        packet=json.loads(messages[-1]['content']); prompt=messages[0]['content']
        if 'pending_results' in packet:
            seen.append('assessment'); value=assessment(packet)
        elif 'knowledge' in packet:
            seen.append('decision')
            value=decision(action('A1')) if not packet['knowledge']['result_analysis'] else decision(outcome='inconclusive')
        elif 'task_status' in packet:
            seen.append('report')
            value={'incident_type':'Chưa xác định','verdict':'inconclusive','reasoning':'Dữ liệu xác thực còn giới hạn.',
                   'findings':[],'hypotheses':[],'unknowns':['Chưa xác minh tính hợp lệ.'],
                   'recommendations':['Kiểm tra với quản trị viên.'],'confidence':None}
        elif 'triage' in packet:
            seen.append('planner'); value=plan()
        else:
            seen.append('triage'); value=triage()
        return {'message':{'content':json.dumps(value)},'done_reason':'stop',
                'prompt_eval_count':123,'eval_count':45}
    flow=AdaptiveWorkflow(events,audit,checkpoint_path=tmp_path/'graph.sqlite3',
        limits=Limits(model_calls=10,tool_calls=12,seconds=600,context_chars=9000),client=client)
    result=flow.run_alert(alert,force_new=True)
    assert seen==['triage','planner','decision','assessment','decision','report']
    metrics=result['performance']
    assert metrics['inference_stages']['evidence_assessment']['calls']==1
    assert metrics['inference_stages']['investigation_decision']['calls']==2
    assert metrics['analyzed_pages']==1 and metrics['pending_results']==0
    assert metrics['batches']==1
    count=len(seen)
    assert flow.run_alert(alert)==result and len(seen)==count


def test_legacy_combined_assessments_remain_readable(setup):
    inputs,audit,_,cp=setup
    batch=collect(setup)
    board=FindingsBoard(inputs)
    pending=board.pending_results(1,'T1')
    old={'plan_version':1,'task_id':'T1','model_call_id':'old-model',
         'findings':[],'hypotheses':[],'mitre_assessments':[],'open_questions':[],
         'proposed_outcome':'inconclusive','outcome_reason':'Legacy assessment',
         'completion_evidence_ids':[],'replan_reason':None,'replan_evidence_ids':[],
         'result_analysis':[{'batch_id':r['batch_id'],'action_id':r['action_id'],
             'evidence_ids':r['evidence_ids'],'guidance_ids':r['guidance_ids'],
             'interpretation':'Legacy accepted interpretation','limitations':[]} for r in pending]}
    audit.call(cp['incident_id'],'legacy-assessment','findings_assessment','findings_board',
        {'plan_version':1,'task_id':'T1'},None,lambda:old)
    state=board.task_projection(1,'T1')
    assert not state['pending_results'] and state['latest_outcome']['proposed_outcome']=='inconclusive'
