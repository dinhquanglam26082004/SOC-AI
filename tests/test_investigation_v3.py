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
    report, _, _ = run(lab, [plan_reply(), repeat, conclude], seen)
    assert len(seen) == 3
    final = seen[2]['schema']
    assert 'anyOf' not in final and final['properties']['decision']['const'] == 'conclude'
    assert 'final round' in seen[2]['messages'][0]['content']
    assert report['stop_reason'] == 'ai_concluded'


def test_citations_outside_the_shown_evidence_are_not_accepted(lab):
    def foreign(schema):
        reply = conclude(schema)
        reply['questions']['Q1']['evidence_ids'] = ['EV-' + '0' * 24]
        return reply

    seen = []
    report, _, _ = run(lab, [plan_reply(), foreign], seen)
    assert report['findings'] == []  # the answer citing unseen evidence was ignored
    assert report['unknowns'] == ['Có bao nhiêu lần đăng nhập thất bại từ nguồn này?']
