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
        assert set(packet['tools']) == (set(MODELS) | {'search_knowledge'}) - {'get_alert'}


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
