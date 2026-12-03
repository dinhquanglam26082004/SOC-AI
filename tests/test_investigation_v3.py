"""V3 loop with a mocked model and temporary databases: the AI drives, code only executes and checks."""
import json

import pytest

from agents.investigation_dashboard import add_adaptive_detail
from agents.investigation_store import InvestigationStore
from agents.investigation_tools import MODELS
from agents.investigation_workflow_v3 import LoopWorkflow
from common.event_store import EventStore
from wazuh_integration.mapper import map_wazuh_alert


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv('AI_GRAPH_PROGRESS_MODE', 'false')
    store = EventStore(tmp_path / 'logs.db')
    audit = InvestigationStore(tmp_path / 'soc_investigations.sqlite3')

    def event(number, groups, minute):
        raw = {'id': str(number), 'timestamp': f'2026-10-25T01:{minute}:00Z',
               'agent': {'id': '007', 'name': 'test-agent', 'ip': '192.0.2.7'}, 'manager': {'name': 'lab'},
               'rule': {'id': '5760', 'level': 8, 'description': 'sshd: authentication failed', 'groups': groups},
               'data': {'srcip': '198.51.100.8', 'srcuser': 'victim'},
               'full_log': f'sshd[{number}]: Failed password for victim from 198.51.100.8 port 5{number} ssh2'}
        record = map_wazuh_alert(raw)
        store.accept(record, False)
        return record

    for n in range(2, 6):
        event(n, ['authentication_failed'], f'0{n}')
    trigger = event(1, ['authentication_failed'], '10')
    return store, audit, trigger


def plan_reply():
    return {'hypotheses': [{'id': 'H1', 'kind': 'malicious', 'statement': 'Dò mật khẩu SSH'},
                           {'id': 'H2', 'kind': 'benign', 'statement': 'Người dùng gõ sai mật khẩu'}],
            'questions': [{'id': 'Q1', 'text': 'Có bao nhiêu lần đăng nhập thất bại từ nguồn này?', 'hypotheses': ['H1', 'H2']}],
            'actions': [{'question_id': 'Q1', 'tool': 'search_auth_events', 'arguments': {'username': 'victim'},
                         'why': 'Đếm các lần xác thực'}]}


def visible(schema):
    question = schema['$defs']['Question']
    answered = question['anyOf'][0] if 'anyOf' in question else question
    return answered['properties']['evidence_ids']['items'].get('enum', [])


def test_reasoning_precedes_status_and_only_resolved_items_cite():
    from agents.investigation_workflow_v3 import assessment_grammar
    tools = {'search_auth_events': {'parameters': {'type': 'object', 'properties': {}}}}
    schema = assessment_grammar(tools, ['Q1'], ['H1'], ['EV-1'], ['Q2'], final=False)
    answered, unresolved = schema['$defs']['Question']['anyOf']
    assert list(answered['properties']) == ['answer', 'evidence_ids', 'status']
    assert answered['properties']['evidence_ids']['minItems'] == 1
    assert unresolved['properties']['evidence_ids']['maxItems'] == 0
    resolved, open_ = schema['$defs']['Hypothesis']['anyOf']
    assert list(resolved['properties']) == ['rationale', 'evidence_ids', 'status']
    # Each question and hypothesis exactly once, keyed by its ID.
    branch = schema['anyOf'][0]['properties']
    assert branch['questions']['required'] == ['Q1'] and branch['hypotheses']['required'] == ['H1']
    assert open_['properties']['evidence_ids']['maxItems'] == 0


def conclude(schema):
    ref = visible(schema)[0]
    return {'questions': {'Q1': {'answer': 'Có nhiều lần thất bại từ 198.51.100.8.', 'evidence_ids': [ref],
                                 'status': 'answered'}},
            'hypotheses': {'H1': {'rationale': 'Thất bại lặp lại', 'evidence_ids': [ref], 'status': 'supported'},
                           'H2': {'rationale': 'Chưa loại trừ', 'evidence_ids': [], 'status': 'open'}},
            'new_questions': [], 'decision': 'conclude',
            'conclusion': {'verdict': 'inconclusive', 'incident_type': 'SSH brute force',
                           'summary': 'Nhiều lần đăng nhập thất bại; cần chuyên viên xác minh.',
                           'recommendations': ['Kiểm tra nguồn 198.51.100.8']}}


def model(replies, seen):
    queue = iter(replies)

    def client(messages, *, schema, timeout, model=None):
        seen.append({'messages': messages, 'schema': schema})
        reply = next(queue)
        content = reply(schema) if callable(reply) else reply
        return {'message': {'content': json.dumps(content, ensure_ascii=False)}, 'done_reason': 'stop',
                'prompt_eval_count': 100, 'eval_count': 50}
    return client


def run(lab, replies, seen):
    store, audit, trigger = lab
    workflow = LoopWorkflow(store, audit, client=model(replies, seen))
    return workflow.run_alert(trigger, force_new=True), audit, trigger


def test_ai_plans_reads_and_concludes_in_two_model_calls(lab):
    seen = []
    report, audit, trigger = run(lab, [plan_reply(), conclude], seen)
    assert len(seen) == 2  # one plan, one assessment that also concludes
    assert report['investigation_engine'] == 'adaptive_v3' and report['stop_reason'] == 'ai_concluded'
    assert report['findings'][0]['statement'].startswith('Có nhiều lần thất bại')
    assert report['unknowns'] == []  # the only question was answered
    status = {h['id']: h['status'] for h in report['hypotheses']}
    assert status == {'H1': 'supported', 'H2': 'open'}
    # The assessment saw what the chosen query returned, including its summary.
    packet = json.loads(seen[1]['messages'][1]['content'])
    assert packet['queries'][0]['tool'] == 'search_auth_events'
    assert any(e['kind'] == 'aggregate' for e in packet['evidence'])
    # The AI sees and cites short names; the report keeps the stored evidence IDs.
    assert [e['evidence_id'] for e in packet['evidence']] == [f'E{i}' for i in range(1, len(packet['evidence']) + 1)]
    assert packet['queries'][0]['result_id'].startswith('E')
    assert report['findings'][0]['evidence_ids'][0].startswith('EV-')
    # The dashboard shows each question as a task with its rounds.
    incident = audit.current(trigger['id'])['id']
    detail = add_adaptive_detail(audit, audit.detail(incident, 'activity'))
    task, = detail['adaptive']['tasks']
    assert task['status'] == 'completed' and task['batches'][0]['actions'][0]['tool'] == 'search_auth_events'


def test_every_granted_tool_is_offered_without_rule_mapping(lab):
    seen = []
    run(lab, [plan_reply(), conclude], seen)
    for call in seen:
        packet = json.loads(call['messages'][1]['content'])
        assert set(packet['tools']) == (set(MODELS) | {'search_knowledge'}) - {'get_alert','search_runbook'}


def test_a_round_without_new_information_is_followed_by_a_round_that_must_conclude(lab):
    def repeat(schema):
        reply = conclude(schema)
        reply.update(decision='investigate', actions=plan_reply()['actions'])  # same query again
        reply.pop('conclusion')
        reply['questions']['Q1'].update(status='open', evidence_ids=[])
        return reply

    seen = []
    report, audit, trigger = run(lab, [plan_reply(), repeat, conclude], seen)
    assert len(seen) == 3
    final = seen[2]['schema']
    assert 'anyOf' not in final and final['properties']['decision']['const'] == 'conclude'
    assert 'final round' in seen[2]['messages'][0]['content']
    assert report['stop_reason'] == 'ai_concluded'
    # The repeated request (only the page size differs) was not run again, and the AI is told so.
    incident = audit.current(trigger['id'])['id']
    assert audit.counts(incident)['tool'] == 2  # trigger + the one real search
    packet = json.loads(seen[2]['messages'][1]['content'])
    assert [q['status'] for q in packet['queries']] == ['ok', 'duplicate']
    assert packet['queries'][1]['error'] == 'already_queried_in_round_0'


def test_a_stated_scope_window_and_an_omitted_one_are_the_same_request(lab):
    def omit_window(schema):
        reply = conclude(schema)
        reply.update(decision='investigate', actions=[{'question_id': 'Q1', 'tool': 'search_auth_events',
                                                       'arguments': {'username': 'victim'}, 'why': 'Đếm lại'}])
        reply.pop('conclusion')
        reply['questions']['Q1'].update(status='open', evidence_ids=[])
        return reply

    plan = plan_reply()
    store, audit, trigger = lab
    seen = []
    workflow = LoopWorkflow(store, audit, client=model([plan, omit_window, conclude], seen))
    # The plan states the incident window explicitly; the next round leaves it out.
    original = workflow._plan

    def plan_with_window():
        board, actions = original()
        scope = workflow.tools.envelope('ok')['scope']
        return board, [a.model_copy(update={'arguments': {**a.arguments, 'since': scope['since'],
                                                          'until': scope['until']}}) for a in actions]
    workflow._plan = plan_with_window
    workflow.run_alert(trigger, force_new=True)
    packet = json.loads(seen[2]['messages'][1]['content'])
    assert [q['status'] for q in packet['queries']] == ['ok', 'duplicate']


def test_request_identity_ignores_page_size_and_empty_arguments():
    from agents.investigation_workflow_v3 import request_key
    assert request_key('search_auth_events', {'username': 'victim'}) == \
        request_key('search_auth_events', {'limit': 20, 'username': ' victim', 'ip': None})
    assert request_key('search_auth_events', {'username': 'victim'}) != \
        request_key('search_auth_events', {'username': 'victim', 'ip': '198.51.100.8'})


def test_answered_questions_are_not_reassessed(lab):
    def answer_and_ask(schema):
        ref = visible(schema)[0]
        return {'questions': {'Q1': {'answer': 'Có 4 lần thất bại từ 198.51.100.8.', 'evidence_ids': [ref],
                                     'status': 'answered'}},
                'hypotheses': {'H1': {'rationale': 'Bốn lần thất bại liên tiếp', 'evidence_ids': [ref],
                                      'status': 'supported'},
                               'H2': {'rationale': 'Chưa có dữ kiện', 'evidence_ids': [], 'status': 'open'}},
                'new_questions': [{'id': 'Q2', 'text': 'Nguồn này có đăng nhập thành công không?',
                                   'hypotheses': ['H1']}],
                'decision': 'investigate',
                'actions': [{'question_id': 'Q2', 'tool': 'search_auth_events',
                             'arguments': {'ip': '198.51.100.8'}, 'why': 'Tìm lần thành công'}]}

    def close(schema):
        for branch in schema.get('anyOf', [schema]):
            assert list(branch['properties']['questions']['properties']) == ['Q2']
        return {'questions': {'Q2': {'answer': 'Chưa thấy lần thành công.', 'evidence_ids': [],
                                     'status': 'unanswerable'}},
                'hypotheses': {'H1': {'rationale': 'Bốn lần thất bại liên tiếp', 'evidence_ids': [],
                                      'status': 'open'},
                               'H2': {'rationale': 'Chưa có dữ kiện', 'evidence_ids': [], 'status': 'open'}},
                'new_questions': [], 'decision': 'conclude',
                'conclusion': {'verdict': 'inconclusive', 'incident_type': 'SSH brute force',
                               'summary': 'Cần chuyên viên xác minh.', 'recommendations': []}}

    seen = []
    report, _, _ = run(lab, [plan_reply(), answer_and_ask, close], seen)
    assert len(seen) == 3
    # Q1 stays answered from round 1; only Q2 was asked about again.
    assert report['findings'][0]['statement'] == 'Có 4 lần thất bại từ 198.51.100.8.'
    packet = json.loads(seen[2]['messages'][1]['content'])
    assert {q['id']: q['status'] for q in packet['questions']} == {'Q1': 'answered', 'Q2': 'open'}


def test_a_verdict_that_contradicts_the_board_is_held_for_review(lab):
    def benign(schema):
        reply = conclude(schema)
        reply['conclusion']['verdict'] = 'benign'  # but H1 (malicious) is supported and H2 open
        return reply

    seen = []
    report, _, _ = run(lab, [plan_reply(), benign], seen)
    assert report['model_verdict'] == 'benign' and report['verdict'] == 'inconclusive'
    assert any('no supported benign hypothesis' in r for r in report['policy_adjustments'])
    assert report['needs_analyst'] is True


def test_verdict_conflict_rules():
    from agents.investigation_workflow_v3 import verdict_conflict
    board = [{'id': 'H1', 'kind': 'malicious'}, {'id': 'H2', 'kind': 'benign'}]

    def status(**values):
        return {k: {'status': v} for k, v in values.items()}
    assert verdict_conflict('malicious', board, status(H1='supported', H2='refuted')) is None
    assert verdict_conflict('benign', board, status(H1='refuted', H2='supported')) is None
    assert verdict_conflict('inconclusive', board, {}) is None
    assert 'both marked supported' in verdict_conflict('malicious', board, status(H1='supported', H2='supported'))
    assert verdict_conflict('malicious', board, status(H1='open', H2='open'))
    assert 'unrefuted' in verdict_conflict('benign', board, status(H1='open', H2='supported'))


def test_counted_summaries_corroborate_but_empty_ones_do_not():
    from agents.investigation_policy import corroborating_ids
    counted = {'evidence_id': 'EV-A', 'evidence_type': 'aggregate',
               'data': {'authentication_summary': {'scope': {'agent_id': '001'},
                                                   'groups': [{'failure_count': 8, 'success_count': 0}]}}}
    empty = {'evidence_id': 'EV-B', 'evidence_type': 'aggregate',
             'data': {'authentication_summary': {'scope': {'agent_id': '001'}, 'groups': []}}}
    observed = {'evidence_id': 'EV-C', 'evidence_type': 'observed', 'data': {}}
    trigger = {'evidence_id': 'EV-T', 'evidence_type': 'trigger', 'data': {}}
    assert corroborating_ids([counted, empty, observed, trigger]) == {'EV-A', 'EV-C'}


def test_citations_outside_the_shown_evidence_are_not_accepted(lab):
    def foreign(schema):
        reply = conclude(schema)
        reply['questions']['Q1']['evidence_ids'] = ['EV-' + '0' * 24]
        return reply

    seen = []
    report, _, _ = run(lab, [plan_reply(), foreign], seen)
    assert report['findings'] == []  # the answer citing unseen evidence was ignored
    assert report['unknowns'] == ['Có bao nhiêu lần đăng nhập thất bại từ nguồn này?']


def test_old_v2_dossier_remains_readable_without_v2_runtime(lab):
    store,audit,trigger=lab
    incident=audit.create(trigger['id'],{})['id']
    audit.update(incident,{'investigation_engine':'adaptive_v2'},status='completed',report={'verdict':'inconclusive'})
    detail=add_adaptive_detail(audit,audit.detail(incident,'activity'))
    assert detail['adaptive']['engine']=='adaptive_v2'
    assert detail['adaptive']['tasks']==[]


def test_active_v2_checkpoint_is_not_resumed_as_v3(lab):
    store,audit,trigger=lab
    incident=audit.create(trigger['id'],{})['id']
    audit.update(incident,{'investigation_engine':'adaptive_v2'})
    from agents.investigation_schema import WorkflowError
    with pytest.raises(WorkflowError,match='engine_mismatch'):
        LoopWorkflow(store,audit).run_alert(trigger,force_new=True)
    assert audit.current(trigger['id'])['id']==incident


def test_all_small_rootkit_records_share_one_assessment(lab,monkeypatch):
    store,audit,trigger=lab
    monkeypatch.setenv('OLLAMA_NUM_CTX','6144')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT','1024')
    workflow=LoopWorkflow(store,audit)
    workflow.id=audit.create(trigger['id'],workflow.default_limits.model_dump())['id']
    workflow.alert=trigger
    from agents.investigation_inputs import InvestigationInputs
    workflow.inputs=InvestigationInputs(store,audit,incident_id=workflow.id,agent_id=trigger['agent']['id'],
                                       allowed_tools=set(MODELS)|{'search_knowledge'})
    workflow.tools=workflow.inputs.task_tools()
    workflow.tool_view=workflow._catalog()
    records=[('module','kernel: diamorphine: module verification failed - tainting kernel')]
    records += [(str(pid),f"Process '{pid}' hidden from /proc.") for pid in (6778,6780,6781,6782)]
    refs=[audit.add_evidence(workflow.id,key,'observed',{'agent':{'id':'007'},'full_log':log},
                             'search_rootkit_evidence',{}) for key,log in records]
    board={'hypotheses':[{'id':'H1','kind':'malicious','statement':'Nghi che giấu tiến trình'}],
           'questions':[{'id':'Q1','text':'Log module và cảnh báo tiến trình có liên quan không?','hypotheses':['H1']}],
           'status':{},'hypothesis_status':{}}
    from agents.investigation_workflow_v3 import ASSESS_SYSTEM
    packet,aliases=workflow._assessment_packet(board,[],ASSESS_SYSTEM,refs)
    assert set(refs)<=set(aliases.values())
    assert 'diamorphine' in json.dumps(packet['evidence'])
    assert packet['shown_of_total']==[5,5]


def test_missing_hypothesis_assessment_cannot_produce_a_final_verdict(lab):
    def incomplete(schema):
        reply=conclude(schema)
        del reply['hypotheses']['H2']
        return reply
    seen=[]
    report,audit,trigger=run(lab,[plan_reply(),incomplete,incomplete],seen)
    assert report['verdict']=='inconclusive'
    assert report['stop_reason']=='invalid_assessment'
    assert audit.current(trigger['id'])['summary']['error'].startswith('ValueError: Assess every')


def continue_with(schema, question_id='Q1', arguments=None):
    reply=conclude(schema)
    reply.update(decision='investigate',actions=[{'question_id':question_id,'tool':'search_auth_events',
        'arguments':arguments or {'ip':'198.51.100.8'},'why':'Verify the remaining question'}])
    reply.pop('conclusion')
    reply['questions']['Q1'].update(status='open',evidence_ids=[],answer='Not independently verified')
    return reply


def test_undeclared_action_is_repaired_without_losing_board_or_forcing_conclusion(lab):
    seen=[]
    def bad(schema): return continue_with(schema,'Q3')
    def repair(schema): return continue_with(schema)
    report,audit,trigger=run(lab,[plan_reply(),bad,repair,conclude],seen)
    assert len(seen)==4
    correction=json.loads(seen[2]['messages'][1]['content'])
    assert 'undeclared question' in correction['repair_error']
    assert correction['evidence']==json.loads(seen[1]['messages'][1]['content'])['evidence']
    # No rejected assessment was committed as an answered question.
    assert correction['questions'][0]['status']=='open'
    assert 'final round' not in seen[3]['messages'][0]['content']
    incident=audit.current(trigger['id'])['id']
    assert audit.counts(incident)['tool']==3
    with audit.connect() as db:
        assert db.execute("select count(*) from calls where incident_id=? and kind='v3_validation'",(incident,)).fetchone()[0]==1
    assert report['stop_reason']=='ai_concluded'


def test_repair_exhaustion_keeps_question_unresolved_and_audits_both_errors(lab):
    seen=[]
    bad=lambda schema:continue_with(schema,'Q3')
    report,audit,trigger=run(lab,[plan_reply(),bad,bad],seen)
    assert len(seen)==3
    assert report['stop_reason']=='invalid_assessment'
    assert report['verdict']=='inconclusive'
    assert report['findings']==[]
    assert report['unknowns']
    incident=audit.current(trigger['id'])['id']
    with audit.connect() as db:
        assert db.execute("select count(*) from calls where incident_id=? and kind='v3_validation'",(incident,)).fetchone()[0]==2
    assert audit.counts(incident)['tool']==2


def test_execution_never_silently_skips_an_unknown_question():
    from agents.investigation_workflow_v3 import ChosenAction
    action=ChosenAction(question_id='Q3',tool='search_auth_events',arguments={},why='Check')
    with pytest.raises(ValueError,match='undeclared question'):
        LoopWorkflow._run_actions(None,0,[action],{'questions':[{'id':'Q1'}]})


def test_failed_tool_is_not_exhausted_coverage_or_a_forced_final_round(lab):
    seen=[]
    fail=lambda schema:continue_with(schema,arguments={'agent_id':'outside-grant'})
    report,_,_=run(lab,[plan_reply(),fail,conclude],seen)
    assert 'final round' not in seen[2]['messages'][0]['content']
    packet=json.loads(seen[2]['messages'][1]['content'])
    assert packet['queries'][-1]['status'] in {'error','blocked'}
    assert packet['questions'][0]['status']=='open'
    assert 'answer' not in packet['questions'][0]
    assert report['stop_reason']=='ai_concluded'


def test_catalog_preserves_actual_observation_limits():
    from agents.investigation_workflow_v3 import compact_tool_catalog
    registry={'read':{'capability':'Retained file events','limits':'Not a live process visibility check'}}
    text=compact_tool_catalog(registry)['read']
    assert 'Retained file events' in text and 'Not a live process visibility check' in text


def test_policy_hold_is_exposed_in_unknowns_even_when_model_answered_everything():
    workflow=LoopWorkflow.__new__(LoopWorkflow)
    workflow.verify=lambda state:{'report':{'verdict':'malicious','unknowns':[],
        'policy_adjustments':['Missing independent endpoint snapshot'],'review_reasons':[]}}
    report=workflow._verify({'unresolved':False})['report']
    assert report['verdict']=='inconclusive'
    assert any('Missing independent endpoint snapshot' in item for item in report['unknowns'])


def test_same_round_duplicate_exposes_shared_result_not_an_empty_search(lab):
    plan=plan_reply()
    plan['questions'].append({'id':'Q2','text':'Does the same source have related failures?','hypotheses':['H1','H2']})
    plan['actions'].append({**plan['actions'][0],'question_id':'Q2'})
    def close(schema):
        reply=conclude(schema)
        reply['questions']['Q2']={**reply['questions']['Q1'],'answer':'The same retained search returned failures.'}
        return reply
    seen=[]
    report,audit,trigger=run(lab,[plan,close],seen)
    incident=audit.current(trigger['id'])['id']
    with audit.connect() as db:
        record=json.loads(db.execute("select result from calls where incident_id=? and id='v3-round-0'",(incident,)).fetchone()[0])
    original,duplicate=record['actions']
    assert duplicate['status']=='duplicate'
    assert duplicate['returned_count']==original['returned_count']
    assert duplicate['evidence_ids']==original['evidence_ids']
    assert duplicate['call_id']==original['call_id']
    assert duplicate['duplicate_of_status']==original['status']
    assert not duplicate['executed']
    assert audit.counts(incident)['tool']==2


def test_v3_returns_english_assessment_without_a_translation_call(lab):
    def english(schema):
        reply=conclude(schema)
        reply['questions']['Q1']['answer']='Repeated SSH failures were recorded from 198.51.100.8.'
        reply['hypotheses']['H1']['rationale']='Repeated failures support the password-guessing hypothesis.'
        reply['hypotheses']['H2']['rationale']='A legitimate explanation has not been excluded.'
        reply['conclusion']['summary']='Repeated authentication failures require further verification.'
        reply['conclusion']['recommendations']=['Verify the source host and authentication context.']
        return reply
    seen=[]
    report,_,_=run(lab,[plan_reply(),english],seen)
    assert len(seen)==2
    for call in seen:
        system=call['messages'][0]['content']
        assert 'in English' in system
        assert 'tiếng Việt' not in system
    assert report['findings'][0]['statement']=='Repeated SSH failures were recorded from 198.51.100.8.'
    assert report['reasoning']=='Repeated authentication failures require further verification.'


def test_v3_excludes_runbook_and_playbook_corpus_from_schema_and_backend(lab):
    store,audit,trigger=lab
    seen=[]
    workflow=LoopWorkflow(store,audit,client=model([plan_reply(),conclude],seen))
    workflow.run_alert(trigger,force_new=True)
    registry=workflow.inputs.registry()
    assert 'search_runbook' not in registry
    assert registry['search_knowledge']['parameters']['properties']['corpus']['enum']==['mitre','cve']
    with pytest.raises(PermissionError,match='corpus'):
        workflow.inputs.search_knowledge({'corpus':'playbooks','question':'system update'})
    assert not workflow.tools.execute('search_runbook',{'query':'system update'})['status']=='ok'


def test_detail_action_resolves_short_id_and_reuses_the_stored_event(lab):
    seen=[]
    def inspect(schema):
        packet=json.loads(seen[-1]['messages'][1]['content'])
        ref=next(e['evidence_id'] for e in packet['evidence'] if e['kind']=='trigger')
        reply=continue_with(schema,arguments={'evidence_id':ref})
        reply['actions'][0]['tool']='get_event_details'
        return reply
    report,audit,trigger=run(lab,[plan_reply(),inspect,conclude],seen)
    incident=audit.current(trigger['id'])['id']
    with audit.connect() as db:
        row=db.execute("select args,result from calls where incident_id=? and kind='tool' and name='get_event_details'",(incident,)).fetchone()
    assert row is not None
    args=json.loads(row['args']); result=json.loads(row['result'])
    assert args['arguments']['evidence_id'].startswith('EV-')
    assert result['status'] in {'ok','truncated'}
    assert result['items'][0]['evidence_id']==args['arguments']['evidence_id']
    assert report['stop_reason']=='ai_concluded'


def test_rootkit_metadata_survives_executor_and_prompt_without_false_sampling():
    from agents.investigation_executor import TaskAction,TaskToolExecutor
    action=TaskAction(id='A1',task_id='V3',tool='search_rootkit_evidence',arguments={'pid':6782},
                      question='Which observations are available?',rationale='Check',hypothesis_ids=['H1'],depends_on=[])
    result={'status':'ok','items':[{'evidence_id':f'EV-{n}','evidence_type':'observed'} for n in range(4)],
            'total_matched':5,'consolidated_count':4,'truncated':False,'target_pid':6782,
            'snapshot_count':0,'positive_snapshot_count':0,'source_coverage':'No endpoint snapshot available',
            'interpretation':'Repeated rootcheck alerts are not independent process confirmation.'}
    outcome=TaskToolExecutor.__new__(TaskToolExecutor)._outcome(action,result)
    outcome['question_id']='Q1'
    query=LoopWorkflow.__new__(LoopWorkflow)._queries([{'actions':[outcome]}])[0]
    assert query['n']==4 and query['matched_records']==5 and not query['truncated']
    assert query['consolidated_count']==4 and query['snapshot_count']==0
    assert query['target_pid']==6782 and 'No endpoint snapshot' in query['source_coverage']
    assert query['result_ids']==['EV-0','EV-1','EV-2','EV-3']
    assert 'independent' in query['interpretation']
    assert 'total' not in query


def test_tool_parameter_help_is_shared_between_registry_and_legacy_definitions():
    from agents.investigation_inputs import KnowledgeQuestion
    from agents.investigation_catalog import tool_registry
    from agents.investigation_tools import definitions
    registry=tool_registry(set(MODELS)|{'search_knowledge'},KnowledgeQuestion)
    legacy={d['function']['name']:d['function']['parameters'] for d in definitions()}
    for tool,fields in [('search_auth_events',['ip']),('search_rootkit_evidence',['ip','pid']),
                        ('search_file_changes',['file_path']),('get_event_details',['evidence_id'])]:
        for field in fields:
            assert registry[tool]['parameters']['properties'][field]['description']==legacy[tool]['properties'][field]['description']
    assert 'not agent IP' in registry['search_auth_events']['parameters']['properties']['ip']['description']
    assert '/proc/PID' in registry['search_file_changes']['parameters']['properties']['file_path']['description']


def test_reference_excerpt_fits_byte_budget_and_never_becomes_factual_evidence():
    from agents.investigation_evidence_rank import pack_ranked,size
    guidance={'evidence_id':'G1','evidence_type':'guidance','source_record_id':'reference',
              'data':{'text':'Reference instructions only. '*40}}
    packet=pack_ranked([guidance],2000,guidance_budget=240)
    assert packet['guidance'] and size(packet['guidance'])<=240
    assert not packet['evidence'] and not packet['allowed_factual_evidence_ids']
