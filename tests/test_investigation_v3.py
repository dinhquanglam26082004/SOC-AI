"""V3 loop with a mocked model and temporary databases: the AI drives, code only executes and checks."""
import json

import pytest

from agents.investigation_dashboard import add_adaptive_detail
from agents.investigation_store import InvestigationStore
from agents.investigation_tools import MODELS
from agents.investigation_workflow_v3 import LoopWorkflow
from common.event_store import EventStore
from wazuh_integration.mapper import map_wazuh_alert


def test_v3_activity_round_validation_error_is_not_success():
    row = dict(id='v3-round-2', kind='v3_round', name='v3_loop', state='completed', started=1, finished=2,
               result=json.dumps({'round': 2, 'error': 'invalid_assessment', 'actions': []}))
    item = InvestigationStore.activity_item(row)
    assert item['outcome'] == 'error'
    assert item['error'] == 'invalid_assessment'
    assert item['investigation_round'] == 2
    assert item['v3_record']['executed_tools'] == 0


@pytest.mark.parametrize('name', ['v3_planner', 'v3_assessor'])
def test_activity_projects_structured_model_tool_requests(name):
    row = dict(id='model-test', kind='model', name=name, state='completed', started=1, finished=2,
               result=json.dumps({'message': {'content': json.dumps({'actions': [
                   {'tool': 'search_auth_events', 'question_id': 'Q2', 'why': 'Check source',
                    'arguments': {'limit': 0}}]})}}))
    item = InvestigationStore.activity_item(row)
    assert item['selected_tools'] == [{'name': 'search_auth_events', 'question_id': 'Q2',
                                       'reason': 'Check source', 'arguments': {'limit': 0}}]
    row['result'] = json.dumps({'message': {'content': '{incomplete'}})
    assert InvestigationStore.activity_item(row)['selected_tools'] == []
    row['result'] = json.dumps({'message': {'content': '{}', 'tool_calls': [
        {'function': {'name': 'get_alert', 'arguments': {}}}]}})
    assert InvestigationStore.activity_item(row)['selected_tools'] == [{'name': 'get_alert', 'arguments': {}}]
    row['result'] = json.dumps({'message': {'content': json.dumps({'decision': 'conclude'})}})
    assert InvestigationStore.activity_item(row)['model_decision'] == 'conclude'
    assert InvestigationStore.activity_item(row)['selected_tools'] == []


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
    full = add_adaptive_detail(audit, audit.detail(incident, 'activity', limit=100))['items']
    assert all(x['investigation_engine'] == 'adaptive_v3' for x in full)
    assert [x['started'] for x in full] == sorted(x['started'] for x in full)
    call_ids = [x['id'] for x in full if x['kind'] != 'stage']
    assert call_ids.index('v3-plan') < call_ids.index('v3-board-0') < call_ids.index('v3-round-0')
    assert call_ids.index('v3-round-0') < call_ids.index('v3-assess-1') < call_ids.index('v3-round-1')
    records = {x['id']: x for x in full if x['kind'] in {'v3_plan', 'v3_round'}}
    assert records['v3-board-0']['v3_record'] == {'hypotheses': 2, 'questions': 1}
    assert records['v3-round-0']['investigation_round'] == 0
    assert records['v3-round-1']['v3_record']['decision'] == 'conclude'
    assert 'board' not in records['v3-round-1']['v3_record']
    paged = []
    for offset in range(0, len(full), 3):
        paged.extend(audit.detail(incident, 'activity', limit=3, offset=offset)['items'])
    assert [(x['kind'], x['id']) for x in paged] == [(x['kind'], x['id']) for x in full]


def test_every_granted_tool_is_offered_without_rule_mapping(lab):
    seen = []
    run(lab, [plan_reply(), conclude], seen)
    for call in seen:
        packet = json.loads(call['messages'][1]['content'])
        assert set(packet['tools']) == (set(MODELS) | {'search_knowledge'}) - {'get_alert'}


def test_english_model_output_is_preserved_without_translation_call(lab):
    plan = plan_reply()
    plan['hypotheses'][0]['statement'] = 'Repeated failures may indicate credential guessing.'
    plan['hypotheses'][1]['statement'] = 'The failures may be legitimate authentication errors.'
    plan['questions'][0]['text'] = 'How many authentication failures were retained?'
    plan['actions'][0]['why'] = 'Count recorded outcomes for the account.'
    answer = 'Repeated authentication failures were recorded; intent remains unverified.'
    summary = 'The retained events do not establish unauthorized activity.'

    def close(schema):
        reply = conclude(schema)
        reply['questions']['Q1']['answer'] = answer
        for hypothesis in reply['hypotheses'].values():
            hypothesis.update(rationale='The available observations do not resolve the explanation.',
                              evidence_ids=[], status='open')
        reply['conclusion'].update(incident_type='Authentication activity', summary=summary,
                                   recommendations=['Verify authorization with the account owner.'])
        return reply

    seen = []
    report, audit, trigger = run(lab, [plan, close], seen)
    assert len(seen) == 2
    assert report['findings'][0]['statement'] == answer
    assert report['reasoning'] == summary
    stored = audit.current(trigger['id'])['report']
    assert stored['reasoning'] == summary and stored['findings'][0]['statement'] == answer


def test_guidance_and_facts_fit_configured_context(lab, monkeypatch):
    from agents.investigation_evidence_rank import size
    monkeypatch.setenv('OLLAMA_NUM_CTX', '6144')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '1024')
    # Exercise conservative packing rather than the mock's artificial token count.
    monkeypatch.setattr(LoopWorkflow, '_bytes_per_token', lambda self: 1.5)
    store, audit, trigger = lab
    seen = []
    workflow = LoopWorkflow(store, audit, client=model([plan_reply(), conclude], seen))
    initialize = workflow._initialize
    guide = 'MITRE ATT&CK guidance: identify observable behavior and required telemetry; reference only. ' * 7

    def initialize_with_guidance():
        stop = initialize()
        audit.add_evidence(workflow.id, 'prompt-guidance', 'guidance', {'text': guide},
                           'search_knowledge', {'corpus': 'mitre', 'question': 'Which observations distinguish the behavior?'})
        return stop

    workflow._initialize = initialize_with_guidance
    report = workflow.run_alert(trigger, force_new=True)
    assert report['stop_reason'] == 'ai_concluded' and len(seen) == 2
    packet = json.loads(seen[1]['messages'][1]['content'])
    assert packet['evidence'] and packet['guidance']
    assert 'MITRE ATT&CK guidance' in packet['guidance'][0]['text']
    assert {e['evidence_id'] for e in packet['evidence']}.isdisjoint(
        g['guidance_id'] for g in packet['guidance'])
    assert size(packet) <= workflow._budget(seen[1]['messages'][0]['content'])


def test_answer_sources_follow_original_tool_not_empty_question_query(lab):
    plan = plan_reply()
    plan['questions'].append({'id': 'Q2', 'text': 'Có sự kiện tiến trình liên quan không?', 'hypotheses': ['H1']})
    plan['actions'].append({'question_id': 'Q2', 'tool': 'search_process_events', 'arguments': {},
                            'why': 'Kiểm tra log tiến trình liên quan.'})
    seen = []

    def close(schema):
        reply = conclude(schema)
        packet = json.loads(seen[-1]['messages'][1]['content'])
        ref = packet['queries'][0]['result_id']
        reply['questions']['Q2'] = {'answer': 'Dẫn lại dữ liệu xác thực đã có; chưa xác minh tiến trình.',
                                    'evidence_ids': [ref], 'status': 'answered'}
        return reply

    _, audit, trigger = run(lab, [plan, close], seen)
    detail = add_adaptive_detail(audit, audit.detail(audit.current(trigger['id'])['id'], 'activity'))
    question = next(t for t in detail['adaptive']['tasks'] if t['id'] == 'Q2')
    action, = question['batches'][0]['actions']
    assert action['tool'] == 'search_process_events' and action['returned_count'] == 0
    source, = question['answer_evidence_sources']
    assert source['tool'] == 'search_auth_events'
    retrieval, = source['retrievals']
    assert (retrieval['round'], retrieval['question_id']) == (1, 'Q1')
    assert retrieval['reason'] == plan['actions'][0]['why']
    assert retrieval['arguments']['username'] == 'victim'
    assert source['query']['username'] == 'victim'
    assert source['evidence_id'] in question['assessment']['findings'][0]['evidence_ids']


def test_activity_recovers_historical_reasons_without_overwriting_with_reuse(lab):
    def repeat(schema):
        reply = conclude(schema)
        reply.update(decision='investigate', actions=[{**plan_reply()['actions'][0],
                     'why': 'Xác minh lại số lần thất bại cho câu hỏi còn mở.'}])
        reply.pop('conclusion')
        reply['questions']['Q1'].update(status='open', evidence_ids=[])
        return reply

    report, audit, trigger = run(lab, [plan_reply(), repeat, conclude], [])
    incident = audit.current(trigger['id'])['id']
    raw = audit.detail(incident, 'activity', limit=100)
    tool = next(i for i in raw['items'] if i['name'] == 'search_auth_events' and i['kind'] == 'tool')
    assert tool['model_explanation']['reason'] == plan_reply()['actions'][0]['why']
    # Simulate the historical format, without the new per-call metadata.
    args = dict(tool['query'])
    args.pop('model_explanation')
    with audit.connect() as db:
        db.execute('UPDATE calls SET args=? WHERE incident_id=? AND id=?',
                   (json.dumps(args), incident, tool['id']))
    # The page contains only this tool: the matching round can be outside it.
    offset = next(i for i, item in enumerate(raw['items']) if item['id'] == tool['id'])
    page = add_adaptive_detail(audit, audit.detail(incident, 'activity', limit=1, offset=offset))
    item, = page['items']
    assert item['model_explanation'] == {'task_id': 'Q1', 'question': plan_reply()['questions'][0]['text'],
                                         'reason': plan_reply()['actions'][0]['why']}
    original, reused = item['action_contexts']
    assert original['executed'] is True and reused['cache_hit'] is True
    assert reused['reason'] == 'Xác minh lại số lần thất bại cho câu hỏi còn mở.'
    assert reused['question'] == plan_reply()['questions'][0]['text']
    # Enrichment is read-only; the stored tool has not been backfilled.
    unchanged = audit.detail(incident, 'activity', limit=1, offset=offset)['items'][0]
    assert unchanged['model_explanation'] == {}


@pytest.mark.parametrize('kinds', [('malicious',), ('benign',), ('uncertain',),
                                  ('malicious', 'malicious'), ('benign', 'uncertain')])
def test_initial_plan_requires_malicious_and_nonmalicious_hypotheses(kinds):
    from agents.investigation_workflow_v3 import InvestigationPlanV3
    plan = plan_reply()
    plan['hypotheses'] = [{'id': f'H{i}', 'kind': kind, 'statement': 'Initial explanation.'}
                           for i, kind in enumerate(kinds, 1)]
    with pytest.raises(ValueError):
        InvestigationPlanV3.model_validate(plan)


def test_initial_pair_has_distinct_ids_and_allows_extra_uncertain_hypothesis():
    from agents.investigation_workflow_v3 import InvestigationPlanV3
    plan = plan_reply()
    plan['hypotheses'][1]['id'] = 'H1'
    with pytest.raises(ValueError, match='must be unique'):
        InvestigationPlanV3.model_validate(plan)
    plan = plan_reply()
    plan['hypotheses'].append({'id': 'H3', 'kind': 'uncertain', 'statement': 'Another unresolved explanation.'})
    assert len(InvestigationPlanV3.model_validate(plan).hypotheses) == 3
    plan = plan_reply()
    plan['hypotheses'][1]['kind'] = 'uncertain'
    assert len(InvestigationPlanV3.model_validate(plan).hypotheses) == 2


def test_competing_initial_pair_can_share_one_useful_tool_read(lab):
    plan = plan_reply()
    def start(schema):
        assert schema['properties']['hypotheses']['minItems'] == 2
        return plan

    seen = []
    report, audit, trigger = run(lab, [start, conclude], seen)
    assert len(seen) == 2 and report['stop_reason'] == 'ai_concluded'
    incident = audit.current(trigger['id'])['id']
    assert audit.counts(incident)['tool'] == 2  # trigger + the one chosen search
    detail = add_adaptive_detail(audit, audit.detail(incident, 'activity'))
    assert {h['kind'] for h in detail['adaptive']['hypotheses']} == {'malicious', 'benign'}
    assert report['hypotheses'][0]['statement'] == plan['hypotheses'][0]['statement']
    assert len(detail['adaptive']['tasks']) == 1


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
    plan = plan_reply()

    def answer_and_ask(schema):
        ref = visible(schema)[0]
        return {'questions': {'Q1': {'answer': 'Có 4 lần thất bại từ 198.51.100.8.', 'evidence_ids': [ref],
                                     'status': 'answered'}},
                'hypotheses': {'H1': {'rationale': 'Bốn lần thất bại liên tiếp', 'evidence_ids': [ref],
                                      'status': 'supported'},
                               'H2': {'rationale': 'Explanation remains unresolved.', 'evidence_ids': [], 'status': 'open'}},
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
                               'H2': {'rationale': 'Explanation remains unresolved.', 'evidence_ids': [], 'status': 'open'}},
                'new_questions': [], 'decision': 'conclude',
                'conclusion': {'verdict': 'inconclusive', 'incident_type': 'SSH brute force',
                               'summary': 'Cần chuyên viên xác minh.', 'recommendations': []}}

    seen = []
    report, audit, trigger = run(lab, [plan, answer_and_ask, close], seen)
    assert len(seen) == 3
    # Q1 stays answered from round 1; only Q2 was asked about again.
    assert report['findings'][0]['statement'] == 'Có 4 lần thất bại từ 198.51.100.8.'
    packet = json.loads(seen[2]['messages'][1]['content'])
    assert {q['id']: q['status'] for q in packet['questions']} == {'Q1': 'answered', 'Q2': 'open'}
    assert packet['hypotheses'][0]['text'] == plan['hypotheses'][0]['statement']
    assert packet['hypotheses'][0]['kind'] == 'malicious'
    assert report['hypotheses'][0]['statement'] == plan['hypotheses'][0]['statement']
    detail = add_adaptive_detail(audit, audit.detail(audit.current(trigger['id'])['id'], 'activity'))
    assert [h['explanation'] for h in detail['adaptive']['hypotheses']] == [h['statement'] for h in plan['hypotheses']]
    assert [q['id'] for q in detail['adaptive']['tasks']] == ['Q1', 'Q2']
    assert [q['introduced_round'] for q in detail['adaptive']['tasks']] == [0, 1]
    assert all(h['introduced_round'] == 0 for h in detail['adaptive']['hypotheses'])


def test_a_verdict_without_cited_findings_is_still_held_for_review(lab):
    def unsupported(schema):
        reply = conclude(schema)
        reply['questions']['Q1'].update(status='open', evidence_ids=[])
        reply['conclusion']['verdict'] = 'malicious'
        return reply

    seen = []
    report, _, _ = run(lab, [plan_reply(), unsupported], seen)
    assert report['model_verdict'] == 'malicious' and report['verdict'] == 'inconclusive'
    assert report['findings'] == []
    assert any('No cited corroborating observation' in r for r in report['policy_adjustments'])
    assert report['needs_analyst'] is True


@pytest.mark.parametrize('verdict', ['malicious', 'benign'])
def test_verdict_verification_uses_evidence_not_initial_kind(lab, verdict):
    outcomes = []
    for kind in ('malicious', 'benign', 'uncertain'):
        plan = plan_reply()
        plan['hypotheses'][0]['kind'] = kind
        plan['hypotheses'][1]['kind'] = 'malicious' if kind == 'benign' else 'benign'
        if kind == 'uncertain':
            plan['hypotheses'].append({'id': 'H3', 'kind': 'malicious', 'statement': 'Another possible malicious explanation.'})
        plan['questions'][0]['hypotheses'] = ['H1']

        def close(schema):
            reply = conclude(schema)
            if kind == 'uncertain':
                reply['hypotheses']['H3'] = {'rationale': 'Unresolved.', 'evidence_ids': [], 'status': 'open'}
            reply['conclusion']['verdict'] = verdict
            return reply

        seen = []
        report, _, _ = run(lab, [plan, close], seen)
        assert len(seen) == 2 and report['model_verdict'] == verdict
        outcomes.append((report['verdict'], report['policy_adjustments']))
    assert outcomes[0] == outcomes[1] == outcomes[2]
    if verdict == 'benign':
        # Removing the initial-label gate does not remove authorization policy.
        assert outcomes[0][0] == 'inconclusive'
        assert any('positive authorization' in r for r in outcomes[0][1])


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
