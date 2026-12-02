"""Run inside the V2 repo with its installed dependencies; no live LLM needed."""
import json

import pytest

from agents.investigation_inputs import InvestigationInputs
from agents.investigation_planning import InvestigationPlanning
from agents.investigation_schema import Limits
from agents.investigation_store import InvestigationStore
from agents.investigation_tools import MODELS
from common.event_store import EventStore
from evaluation.run_planner import event
from wazuh_integration.mapper import map_wazuh_alert
from test_mitre_context import fixture


@pytest.mark.parametrize('index_available', [True, False])
def test_lean_planning_receives_reference_without_extra_calls(tmp_path, monkeypatch, index_available):
    monkeypatch.setenv('OLLAMA_NUM_CTX', '4096')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '1024')
    index = tmp_path / 'mitre.json'
    if index_available:
        index.write_text(json.dumps(fixture()), encoding='utf-8')
    monkeypatch.setenv('SOC_AI_MITRE_INDEX', str(index))
    raw = event(1, description='SSH authentication failures', groups=('authentication_failed',),
                detail='sshd: Failed password for deploy from 192.0.2.15',
                data={'dstuser':'deploy','srcip':'192.0.2.15'})
    raw['rule']['mitre'] = {'id':['T1110.001']}
    raw['agent']['os'] = {'name':'Ubuntu'}
    record = map_wazuh_alert(raw)
    events = EventStore(tmp_path / 'events.sqlite')
    audit = InvestigationStore(tmp_path / 'audit.sqlite')
    events.accept(record, False)
    case = audit.create(record['id'], Limits(model_calls=4, tool_calls=6).model_dump())
    inputs = InvestigationInputs(events, audit, incident_id=case['id'], agent_id=record['agent']['id'],
                                 allowed_tools=set(MODELS) | {'search_knowledge'})
    inputs.context_bytes_per_token = 1.5
    original = inputs.task_tools().execute('get_alert', {'alert_id':record['id']})
    assert original['status'] == 'ok'
    before = audit.counts(case['id']).get('tool', 0)
    outputs = [
        {'facts':[{'value':'SSH thất bại','origin':'alert'}], 'entities':[],
         'hypotheses':[{'id':'H1','explanation':'Dò mật khẩu','kind':'malicious','origins':['alert']}],
         'gaps':[{'id':'G1','question':'Có chuỗi thất bại?','hypotheses':['H1']}], 'queries':[]},
        {'objective':'Xác minh SSH','limitations':[], 'tasks':[{
            'id':'T1','objective':'Kiểm tra xác thực','question':'Có chuỗi thất bại?', 'gap':'G1',
            'hypotheses':['H1'],'rationale':'Kiểm chứng cảnh báo','origins':['alert','G1'],
            'required_evidence':['Kết quả xác thực SSH'],'candidate_sources':['auth'],
            'priority':'high','dependencies':[], 'completion_criteria':'Xác định số lần và kết quả xác thực'}]},
    ]
    seen = []
    def client(messages, *, schema, timeout):
        packet = json.loads(messages[-1]['content'])
        seen.append(packet)
        guidance = packet['mitre_context']
        assert guidance['trust'] == 'reference_only'
        if index_available:
            assert guidance['status'] == 'ok'
            assert guidance['techniques'][0]['id'] == 'T1110.001'
            assert guidance['techniques'][0]['detections'][0]['analytic'] == 'AN0001'
        else:
            assert guidance['status'] == 'unavailable'
            assert not guidance['techniques']
        return {'message':{'content':json.dumps(outputs[len(seen)-1])},'done_reason':'stop',
                'prompt_eval_count':100,'eval_count':50}
    result = InvestigationPlanning(inputs, client=client).run(lean=True)
    assert result['status'] == 'ok', result
    assert len(seen) == 2
    assert not result['preliminary_reads']
    assert audit.counts(case['id']).get('tool', 0) == before
