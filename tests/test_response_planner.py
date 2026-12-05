"""AI response planning: freeform source citations, approval and simulated execution.
Mocked model and temporary databases only; nothing touches a host."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from agents import response_planner
from agents.response_planner import check_references, plan_response, playbook_response_section, prepare_guidance
from agents.investigation_store import InvestigationStore
from api.app import create_app
from common.runtime_store import RuntimeStore
from wazuh_integration.mapper import map_wazuh_alert

ORIGINAL_D3FEND_RETRIEVE = response_planner.retrieve_d3fend_references


@pytest.fixture(autouse=True)
def no_live_knowledge_db(monkeypatch):
    """Response tests must never consult the operator's live knowledge database."""
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'playbook')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [])

AGENT = {'id': '001', 'name': 'ubuntu-agent', 'ip': '192.168.19.129'}


def dns_alert():
    raw = {'id': '1795080785.760073', 'timestamp': '2026-11-19T09:33:05Z', 'agent': AGENT,
           'manager': {'name': 'soc-manager'},
           'rule': {'id': '100181', 'level': 7, 'description': 'Zeek DNS: nhieu query NULL',
                    'groups': ['zeek', 'zeek_detection', 'zeek_dns_anomaly'],
                    'mitre': {'id': ['T1071.004']}},
           'location': '/opt/zeek/logs/current/dns.log', '_soc_stream': 'archives',
           'data': {'uid': 'C1', 'id': {'orig_h': '192.168.19.129', 'orig_p': '5000',
                                        'resp_h': '192.168.19.130', 'resp_p': '53'},
                    'query': 'vaaaakaswii.tunnel.lab.local', 'qtype_name': 'NULL'}}
    return map_wazuh_alert(raw)


def evidence_items():
    return [
        {'evidence_id': 'EV-agg', 'evidence_type': 'aggregate', 'tool': 'summarize_dns_activity',
         'source_record_id': 'aggregate-1', 'event_time': '2026-11-19T09:40:00Z',
         'data': {'dns_summary': {'scope': {'domain': 'tunnel.lab.local'}, 'unique_subdomains': 180,
                                  'query_types': {'NULL': 41, 'TXT': 27}}}},
        {'evidence_id': 'EV-fim', 'evidence_type': 'observed', 'tool': 'search_file_changes',
         'source_record_id': 'r2', 'event_time': '2026-11-19T09:30:00Z',
         'data': {'file_path': '/etc/systemd/system/net-helper.service', 'file_change': {'event': 'added'}}},
        {'evidence_id': 'EV-guide', 'evidence_type': 'guidance', 'tool': 'search_runbook',
         'source_record_id': 'kb', 'event_time': None, 'data': {'text': 'block evil.example'}},
    ]


def draft(action, target, refs=('EV-agg',), reason='Lý do kiểm thử.', guidance=('G1',)):
    return {'action': action, 'target': target, 'reason': reason, 'evidence_ids': list(refs), 'guidance_ids': list(guidance)}


def playbook():
    return {'status':'matched', 'playbook_id':'PB-TEST', 'playbook_name':'DNS tunneling response', 'playbook_source':'test.txt',
            'playbook_text':'PLAYBOOK ID: PB-TEST\nDNS tunneling\n\nRESPONSE:\n1. Preserve evidence.\n2. Filter the domain.\n3. Disable the service.\n4. Stop the process.\n\nESCALATION:\nReview.\n'}


def d3_reference():
    return {'id': 'D3-DNSDL', 'title': 'DNS Denylisting', 'tactic': 'Isolate', 'version': '1.6.0',
            'source_url': 'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/',
            'text': 'MITRE D3FEND D3-DNSDL\nDefinition: Blocking DNS Network Traffic based on a domain name.'}


def by_target(actions):
    return {(a['action'], a['target']): a for a in actions}


def test_freeform_action_is_not_filled_with_fixed_response_fields():
    action = draft('Phân tích lựa chọn bộ lọc DNS', 'tunnel.lab.local', guidance=['G2'])
    item = check_references([action], evidence=evidence_items(), guidance=prepare_guidance(playbook()))[0]
    assert item['action'] == action['action'] and item['reason'] == action['reason']
    assert item['status'] == 'proposed' and item['requires_approval']
    assert not {'phase', 'impact', 'reversible', 'mitigation', 'command', 'rollback'} & item.keys()



def test_missing_and_unknown_citations_are_not_presented_as_valid():
    items = check_references([
        draft('Đề xuất A', 'host', refs=['EV-unknown'], guidance=['G1']),
        draft('Đề xuất B', 'host', refs=[], guidance=['G-unknown']),
        draft('Đề xuất C', 'host', refs=[], guidance=[]),
    ], evidence=evidence_items(), guidance=prepare_guidance(playbook()))
    assert all(a['status'] == 'rejected' for a in items)
    assert 'bằng chứng' in items[0]['reference_issues'][0]
    assert 'nguồn' in items[1]['reference_issues'][0]
    assert items[1]['guidance_ids'] == []



def test_verdict_does_not_assign_a_hardcoded_action_policy():
    payload = json.dumps({'summary': 'Cần chuyên viên xem xét.', 'actions': [
        draft('Cân nhắc cô lập kết nối', '001', refs=[], guidance=['G1'])]})
    for verdict in ('inconclusive', 'malicious'):
        plan = plan_response(alert=dns_alert(), report={}, verdict=verdict, evidence=evidence_items(),
                             playbook=playbook(), client=fake_client(payload))
        assert plan['actions'][0]['status'] == 'proposed'
        assert plan['actions'][0]['action'] == 'Cân nhắc cô lập kết nối'



def test_empty_recommendations_are_allowed_when_sources_do_not_suffice():
    payload = json.dumps({'summary': 'Chưa có biện pháp phù hợp.', 'actions': []})
    plan = plan_response(alert=dns_alert(), report={}, verdict='inconclusive', evidence=evidence_items(),
                         playbook=playbook(), client=fake_client(payload))
    assert plan['actions'] == [] and plan['schema_version'] == 2



def test_freeform_recommendation_can_leave_target_unspecified():
    payload = json.dumps({'summary': 'Cần xác minh.', 'actions': [{
        'action': 'Đối chiếu phạm vi quan sát', 'reason': 'Cần xác minh nguồn.',
        'guidance_ids': ['G1'], 'evidence_ids': []}]})
    plan = plan_response(alert=dns_alert(), report={}, verdict='inconclusive', evidence=evidence_items(),
                         playbook=playbook(), client=fake_client(payload))
    assert plan['actions'][0]['target'] == ''
    assert plan['actions'][0]['status'] == 'proposed'



def test_recommendations_keep_model_order_without_a_phase_catalog():
    drafts = [draft('Đề xuất B', '001', refs=[], guidance=['G1']),
              draft('Đề xuất A', '001', refs=[], guidance=['G1'])]
    items = check_references(drafts, evidence=evidence_items(), guidance=prepare_guidance(playbook()))
    assert [a['action'] for a in items] == ['Đề xuất B', 'Đề xuất A']



def test_playbook_response_section_is_extracted():
    text = 'PLAYBOOK ID: X\n\nNAME:\nN\n\nRESPONSE:\n1. Block the domain.\n\nESCALATION:\nCall lead.\n'
    assert playbook_response_section(text) == '1. Block the domain.'
    assert playbook_response_section(None) == ''


def test_missing_or_invalid_playbook_does_not_call_model():
    client=fake_client(good_plan())
    with pytest.raises(ValueError,match='playbook'):
        plan_response(alert=dns_alert(),report={},verdict='malicious',evidence=evidence_items(),client=client)
    assert not client.calls
    with pytest.raises(ValueError,match='RESPONSE'):
        prepare_guidance({**playbook(),'playbook_text':'Only investigation guidance.'})


def test_actual_dns_playbook_keeps_response_and_escalation_provenance():
    text=(Path(__file__).resolve().parents[1]/'rag/documents/playbooks/PB-EXT-DNS-TUNNELING.txt').read_text(encoding='utf-8')
    source={**playbook(),'playbook_id':'PB-EXT-DNS-TUNNELING',
            'playbook_source':'PB-EXT-DNS-TUNNELING.txt','playbook_text':text}
    guidance=prepare_guidance(source)
    assert guidance['playbook_id']=='PB-EXT-DNS-TUNNELING' and len(guidance['sha256'])==64
    assert any(p['section']=='RESPONSE' and 'Victim' in p['text'] and 'resolver' in p['text'] for p in guidance['passages'])
    assert any(p['section']=='ESCALATION' and 'phê duyệt' in p['text'] for p in guidance['passages'])


def test_unknown_or_missing_guidance_is_rejected_even_with_valid_evidence():
    payload = json.dumps({'summary': 'Kiểm tra.', 'actions': [
        draft('Đề xuất A', 'tunnel.lab.local', guidance=[]),
        draft('Đề xuất B', 'tunnel.lab.local', guidance=['fake'])]})
    plan = plan_response(alert=dns_alert(), report={}, verdict='malicious', evidence=evidence_items(),
                         playbook=playbook(), client=fake_client(payload))
    assert all(a['status'] == 'rejected' and a['reference_issues'] for a in plan['actions'])
    assert all(not a['guidance_ids'] for a in plan['actions'])



def test_existing_citation_is_not_claimed_to_be_semantically_verified():
    payload = json.dumps({'summary': 'Kiểm tra.', 'actions': [
        draft('Đề xuất tự do', '001', refs=[], guidance=['G2'])]})
    plan = plan_response(alert=dns_alert(), report={}, verdict='malicious', evidence=evidence_items(),
                         playbook=playbook(), client=fake_client(payload))
    assert plan['actions'][0]['status'] == 'proposed'
    assert 'chuyên viên vẫn cần xác minh' in plan['note']



def test_model_can_repair_unknown_source_identifier():
    wrong = json.dumps({'summary': 'Kiểm tra.', 'actions': [draft('Kiểm tra', '001', refs=[], guidance=['G-unknown'])]})
    fixed = json.dumps({'summary': 'Kiểm tra.', 'actions': [draft('Kiểm tra', '001', refs=[], guidance=['G1'])]})
    client = fake_client(wrong, fixed)
    plan = plan_response(alert=dns_alert(), report={}, verdict='inconclusive', evidence=evidence_items(),
                         playbook=playbook(), client=client)
    assert len(client.calls) == 2 and plan['actions'][0]['guidance_ids'] == ['G1']
    assert 'không có trong dữ liệu đã cấp' in client.calls[1][0][-1]['content']



def fake_client(*payloads):
    calls = []

    def client(messages, **kwargs):
        calls.append((messages, kwargs))
        if 'đối chiếu từng đề xuất với từng nguồn MITRE' in messages[0]['content']:
            review_context = json.loads(messages[1]['content'])
            review = {'reviews':[{'comparison_id':c['comparison_id'], 'supported':True, 'reason':'Nguồn phù hợp.'}
                                 for c in review_context['comparisons']]}
            return {'message': {'content': json.dumps(review)}, 'done_reason': 'stop'}
        return {'message': {'content': payloads[min(len(calls) - 1, len(payloads) - 1)]}, 'done_reason': 'stop'}
    client.calls = calls
    return client


def good_plan():
    return json.dumps({'summary': 'Chặn domain tunnel và gỡ persistence.', 'actions': [
        draft('collect_forensics', '001', refs=[]),
        draft('block_domain', 'tunnel.lab.local',guidance=['G2']),
        draft('disable_service', '/etc/systemd/system/net-helper.service', refs=['EV-fim'],guidance=['G3']),
        draft('kill_process', 'iodine',guidance=['G4']),  # not in evidence -> rejected by the gate
    ]})


def test_plan_response_uses_freeform_schema_and_repairs_invalid_json_once():
    client = fake_client('{bad json', good_plan())
    plan = plan_response(alert=dns_alert(), report={'verdict': 'malicious', 'findings': []}, verdict='malicious',
                         evidence=evidence_items(), playbook=playbook(), client=client)
    assert len(client.calls) == 2
    context = json.loads(client.calls[0][0][1]['content'])
    assert 'allowed_actions' not in context and 'CATALOG' not in json.dumps(context)
    assert context['knowledge_guidance']['playbook_id'] == 'PB-TEST'
    assert all(a['status'] == 'proposed' for a in plan['actions'])
    assert all(not {'impact','phase','command','rollback','mitigation'} & a.keys() for a in plan['actions'])
    assert plan['schema_version'] == 2



def test_plan_response_fails_closed_after_invalid_json_repair():
    with pytest.raises(ValueError):
        plan_response(alert=dns_alert(), report={}, verdict='malicious', evidence=evidence_items(),
                      playbook=playbook(), client=fake_client('{bad', '{still bad'))



def test_d3fend_mode_uses_report_and_d3fend_without_playbook(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    seen = []
    def retrieve(alert, report, source):
        seen.append((alert, source))
        return [d3_reference()]
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', retrieve)
    alert = {**dns_alert(), 'playbook_proposal': playbook(), 'grounded_response': {'playbook_id':'PB-OLD'}}
    payload = json.dumps({'summary':'Kiểm tra DNS.', 'actions':[
        draft('block_domain','tunnel.lab.local',guidance=['D3-DNSDL'])]})
    client = fake_client(payload)
    report = {'incident_type':'DNS tunneling', 'reasoning':'Cần xác minh DNS.',
              'findings':[{'statement':'Có truy vấn bất thường.', 'evidence_ids':['EV-agg']}],
              'unknowns':['Chưa xác minh mục đích.']}
    plan = plan_response(alert=alert, report=report, verdict='malicious',
                         evidence=evidence_items(), playbook=None, client=client)
    context = json.loads(client.calls[0][0][1]['content'])
    assert seen and seen[0][1] is None and 'playbook_proposal' not in seen[0][0]
    assert plan['knowledge_guidance']['kind'] == 'd3fend'
    assert 'playbook_id' not in plan['knowledge_guidance']
    # A proposal stored on the alert is never used unless it is passed as the selected playbook.
    assert 'PB-TEST' not in json.dumps(context)
    assert 'evidence' not in context and context['allowed_evidence_ids'] == ['EV-agg']
    assert context['unknowns'] == ['Chưa xác minh mục đích.']
    assert plan['evidence_context']['raw_evidence_sent'] is False
    assert plan['actions'][0]['status'] == 'proposed'
    assert plan['actions'][0]['guidance_ids'] == ['D3-DNSDL']
    assert plan['source_review'] == 'model_reviewed' and len(client.calls) == 2


def test_d3fend_mode_plan_uses_d3fend_only_even_with_a_selected_playbook(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = json.dumps({'summary':'Kiểm tra DNS.', 'actions':[
        draft('Lọc domain','tunnel.lab.local',guidance=['D3-DNSDL']),
        draft('Trích playbook','x',guidance=['G1'])]})
    client = fake_client(payload, payload)
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS','evidence_ids':['EV-agg']}]},
                         verdict='malicious', evidence=evidence_items(), playbook=playbook(), client=client)
    kb = plan['knowledge_guidance']
    assert kb['kind'] == 'd3fend' and 'playbook' not in kb and [p['id'] for p in kb['passages']] == ['D3-DNSDL']
    # The playbook is shown to the analyst separately; it never reaches the planning model.
    sent = json.loads(client.calls[0][0][1]['content'])
    assert 'PB-TEST' not in json.dumps(sent) and 'G1' not in json.dumps(sent['knowledge_guidance'])
    by_action = {a['action']:a for a in plan['actions']}
    assert by_action['Lọc domain']['status'] == 'proposed'
    assert by_action['Trích playbook']['status'] == 'rejected'


def test_d3fend_mode_fails_closed_if_no_trusted_reference(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [])
    client = fake_client('{}')
    with pytest.raises(ValueError, match='D3FEND'):
        plan_response(alert=dns_alert(), report={}, verdict='malicious', evidence=evidence_items(),
                      playbook=playbook(), client=client)
    assert not client.calls


def test_ai_source_review_can_remove_an_unrelated_proposal(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    refs = [d3_reference(), {**d3_reference(), 'id':'D3-OTHER', 'title':'Other',
            'source_url':'https://d3fend.mitre.org/technique/d3f:Other/'}]
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: refs)
    initial = {'summary':'Cần xem xét.', 'actions':[
        draft('Phân tích nguồn','tunnel.lab.local',guidance=['D3-DNSDL','D3-OTHER'])]}
    checked = {'reviews':[{'comparison_id':'C1','supported':True,'reason':'Nguồn mô tả đúng hoạt động.'},
                          {'comparison_id':'C2','supported':False,'reason':'Nguồn mô tả hoạt động khác.'}]}
    calls=[]
    def client(messages, **_):
        calls.append(messages)
        result = checked if 'đối chiếu từng đề xuất với từng nguồn MITRE' in messages[0]['content'] else initial
        return {'message': {'content': json.dumps(result)}, 'done_reason':'stop'}
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]},
                         verdict='inconclusive', evidence=evidence_items(), client=client)
    assert len(calls) == 2 and plan['source_review'] == 'model_reviewed'
    assert [a['guidance_ids'] for a in plan['actions']] == [['D3-DNSDL']]
    assert plan['source_review_excluded'][0]['guidance_ids'] == ['D3-OTHER']
    review_context = json.loads(calls[1][1]['content'])
    assert review_context['comparisons'][0]['source']['id'] == 'D3-DNSDL'
    assert review_context['comparisons'][1]['source']['id'] == 'D3-OTHER'


def test_unconfirmed_source_remains_available_for_analyst_but_not_preview(tmp_path, monkeypatch):
    from agents.response_store import ResponseStore
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.delenv('RESPONSE_EXECUTION_MODE', raising=False)
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = {'summary': 'Cần chuyên viên xem xét.', 'actions': [
        draft('Đối chiếu dữ liệu', '001', guidance=['D3-DNSDL'])]}

    def client(messages, **_):
        if 'đối chiếu từng đề xuất với từng nguồn MITRE' in messages[0]['content']:
            value = {'reviews': [{'comparison_id': 'C1', 'supported': False,
                                  'reason': 'Cần chuyên viên kiểm tra nguồn.'}]}
        else:
            value = payload
        return {'message': {'content': json.dumps(value)}, 'done_reason': 'stop'}

    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]}, verdict='inconclusive',
                         evidence=evidence_items(), client=client)
    action = plan['actions'][0]
    assert action['source_review_status'] == 'unconfirmed'
    assert action['guidance_ids'] == ['D3-DNSDL']
    assert 'chuyên viên' in action['source_review_reason']
    assert response_planner.recommendation_preview(plan, 'INV-1')['status'] == 'no_actions'

    store = ResponseStore(tmp_path / 'plans.sqlite3')
    history = RuntimeStore(str(tmp_path / 'runtime.sqlite3'))
    saved = store.create('alert-test', 'incident-test', plan)
    store.decide(saved['id'], [action['id']], [], alert=dns_alert())
    result = store.execute(saved['id'], history, alert=dns_alert())
    assert result['executed'][0]['status'] == 'simulated'
    assert 'command' not in result['executed'][0]


def test_failed_ai_source_review_does_not_publish_draft_suggestions(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = {'summary':'Cần xem xét.', 'actions':[draft('Kiểm tra','tunnel.lab.local',guidance=['D3-DNSDL'])]}
    def client(messages, **_):
        if 'đối chiếu từng đề xuất với từng nguồn MITRE' in messages[0]['content']:
            raise TimeoutError('review unavailable')
        return {'message':{'content':json.dumps(payload)},'done_reason':'stop'}
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]},
                         verdict='inconclusive', evidence=evidence_items(), client=client)
    assert plan['source_review'] == 'unavailable' and plan['actions'] == []
    assert response_planner.recommendation_preview(plan, 'INV-1')['status'] == 'no_actions'


def test_incomplete_ai_source_review_does_not_publish_unreviewed_actions(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = {'summary':'Cần xem xét.', 'actions':[draft('Kiểm tra','tunnel.lab.local',guidance=['D3-DNSDL'])]}
    def client(messages, **_):
        if 'đối chiếu từng đề xuất với từng nguồn MITRE' in messages[0]['content']:
            return {'message':{'content':json.dumps({'reviews':[]})},'done_reason':'stop'}
        return {'message':{'content':json.dumps(payload)},'done_reason':'stop'}
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]},
                         verdict='inconclusive', evidence=evidence_items(), client=client)
    assert plan['source_review'] == 'unavailable' and plan['actions'] == []


def test_d3fend_rejects_unknown_source_or_evidence_ids(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = json.dumps({'summary': 'Kiểm tra.', 'actions': [
        draft('Đề xuất A', 'tunnel.lab.local', guidance=['D3-FAKE']),
        draft('Đề xuất B', 'tunnel.lab.local', refs=['EV-FAKE'], guidance=['D3-DNSDL'])]})
    plan = plan_response(alert=dns_alert(), report={}, verdict='malicious', evidence=evidence_items(),
                         client=fake_client(payload,payload))
    assert all(action['status'] == 'rejected' for action in plan['actions'])
    assert all(action['reference_issues'] for action in plan['actions'])



def test_d3fend_freeform_action_is_preserved_without_fixed_mitre_mapping(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = json.dumps({'summary': 'Cần đối chiếu.', 'actions': [
        draft('Rà soát chính sách DNS', 'tunnel.lab.local', guidance=['D3-DNSDL'])]})
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]}, verdict='inconclusive', evidence=evidence_items(),
                         client=fake_client(payload))
    item = plan['actions'][0]
    assert item['action'] == 'Rà soát chính sách DNS' and item['guidance_ids'] == ['D3-DNSDL']
    assert item['status'] == 'proposed'
    assert not {'phase','impact','mitigation','command','rollback'} & item.keys()



def test_d3fend_retrieval_caps_at_25_and_keeps_full_text(monkeypatch):
    from rag import query
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', ORIGINAL_D3FEND_RETRIEVE)
    monkeypatch.setenv('RESPONSE_D3FEND_TOP_K', '1')
    monkeypatch.setenv('RESPONSE_D3FEND_CONTEXT_CHARS', '100')
    captured = []
    def retrieve(_question, **kwargs):
        captured.append(kwargs)
        return {'documents': ['Definition: ' + 'Example. ' * 180] * 40,
                'metadatas': [{'type':'d3fend','d3fend_id':f'D3-TEST{i}'} for i in range(40)]}
    monkeypatch.setattr(query, 'smart_retrieve', retrieve)
    monkeypatch.setattr(query, 'keyword_d3fend', lambda *a, **k: {'documents':[], 'metadatas':[]})
    refs = response_planner.retrieve_d3fend_references({'rule':{}}, {}, None)
    assert captured[0]['top_k'] == 100 and len(refs) == 25
    assert sum(len(ref['text']) for ref in refs) > 12000
    assert refs[-1]['text'].endswith('Example. ')


def test_d3fend_response_batches_at_most_25_references(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setenv('OLLAMA_NUM_CTX', '4096')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '512')
    refs = [{**d3_reference(), 'id':f'D3-TEST{i}', 'text':'Definition: ' + 'example ' * 40}
            for i in range(40)]
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: refs)
    seen = []
    def client(messages, **_):
        context = json.loads(messages[1]['content'])
        seen.extend(p['id'] for p in context['knowledge_guidance']['passages'])
        return {'message':{'content':json.dumps({'summary':'Không đủ cơ sở.', 'actions':[]})}, 'done_reason':'stop'}
    plan = plan_response(alert={'rule':{}}, report={}, verdict='inconclusive', evidence=[], client=client)
    assert len(seen) == 25 and set(seen) == {ref['id'] for ref in refs[:25]}
    assert plan['reference_batches'] > 1
    assert len(plan['knowledge_guidance']['passages']) == 25


def test_d3fend_limit_configuration_is_bounded(monkeypatch):
    for value, expected in [('5', 5), ('25', 25), ('99', 25), ('0', 25), ('invalid', 25)]:
        monkeypatch.setenv('RESPONSE_D3FEND_MAX_REFERENCES', value)
        assert response_planner.d3fend_reference_limit() == expected



def test_oversized_source_is_partitioned_without_losing_text(monkeypatch):
    monkeypatch.setenv('OLLAMA_NUM_CTX', '4096')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '512')
    original = 'Định nghĩa ' * 1000
    item = {'id':'D3-TEST', 'text':original}
    batches = response_planner._partition_model_items([item], lambda batch:{'passages':batch},
                                                       'instruction', {}, split_text=True)
    assert len(batches) > 1
    assert ''.join(batch[0]['text'] for batch in batches) == original
    assert all(batch[0]['id'] == item['id'] and batch[0]['text_fragment'] for batch in batches)


def test_response_reuses_report_and_never_sends_saved_logs(monkeypatch):
    import copy
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setenv('OLLAMA_NUM_CTX', '8192')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '2048')
    refs = [{**d3_reference(), 'id':f'D3-TEST{i}'} for i in range(12)]
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: refs)
    evidence = [{
        'evidence_id':'EV-trigger', 'evidence_type':'trigger', 'tool':'get_alert',
        'source_record_id':'alert-1', 'event_time':'2026-12-01T00:00:00Z',
        'data':{'agent':AGENT, 'src_ip':'192.0.2.1', 'dst_ip':'192.0.2.2',
                'rule':{'id':'123', 'level':7, 'description':'Sự kiện thử nghiệm'},
                'full_log':'PRIVATE_RAW_LOG_' + 'a' * 600, 'previous_output':'b' * 900,
                'zeek_connection':{'proto':'tcp','detail':'c' * 200}}},
        {'evidence_id':'EV-aggregate', 'evidence_type':'aggregate', 'tool':'summarize',
         'source_record_id':'aggregate-1', 'event_time':'2026-12-01T00:01:00Z',
         'data':{'authentication_summary':{'scope':{'agent_id':'001'}, 'groups':[],
                  'interpretation':'e' * 500, 'counts_scope':'f' * 180}}}]
    original = copy.deepcopy(evidence)
    report = {'reasoning':'đánh giá ' * 45,
              'findings':[{'statement':'cần xác minh ' * 20, 'evidence_ids':['EV-trigger']}],
              'unknowns':['Chưa xác định mục đích.']}
    seen = []
    def client(messages, **_):
        context = json.loads(messages[1]['content'])
        seen.extend(p['id'] for p in context['knowledge_guidance']['passages'])
        assert 'EV-trigger' in context['allowed_evidence_ids']
        assert 'evidence' not in context and 'PRIVATE_RAW_LOG_' not in messages[1]['content']
        return {'message':{'content':json.dumps({'summary':'Cần xác minh.', 'actions':[]})}, 'done_reason':'stop'}
    plan = plan_response(alert={'rule':{'id':'123','description':'Sự kiện thử nghiệm'}}, report=report,
                         verdict='inconclusive', evidence=evidence, client=client)
    assert plan['evidence_context'] == {'mode':'investigation_report_only', 'raw_evidence_sent':False}
    assert set(seen) == {ref['id'] for ref in refs}
    assert evidence == original


def test_response_only_allows_saved_ids_cited_in_report(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    report = {'findings':[{'statement':'Một tín hiệu.', 'evidence_ids':['EV-agg','EV-guide','EV-missing']}]}
    invalid = json.dumps({'summary':'Kiểm tra.', 'actions':[
        draft('Kiểm tra', '001', refs=['EV-fim'], guidance=['D3-DNSDL'])]})
    client = fake_client(invalid, invalid)
    plan = plan_response(alert=dns_alert(), report=report, verdict='inconclusive',
                         evidence=evidence_items(), client=client)
    context = json.loads(client.calls[0][0][1]['content'])
    assert context['allowed_evidence_ids'] == ['EV-agg']
    assert context['findings'][0]['evidence_ids'] == ['EV-agg']
    assert plan['actions'][0]['status'] == 'rejected'


def test_large_report_is_compacted_when_it_would_exclude_sources(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setenv('OLLAMA_NUM_CTX', '4096')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '512')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    report = {'reasoning':'Báo cáo dài. ' * 100,
              'findings':[{'statement':'Quan sát. ' * 100, 'evidence_ids':['EV-agg']}] * 8,
              'unknowns':['Chưa xác định. ' * 30] * 5}
    def client(messages, **_):
        context = json.loads(messages[1]['content'])
        assert context['report_context']['truncated']
        assert context['knowledge_guidance']['passages'][0]['id'] == 'D3-DNSDL'
        return {'message':{'content':json.dumps({'summary':'Cần xác minh.', 'actions':[]})}, 'done_reason':'stop'}
    plan = plan_response(alert=dns_alert(), report=report, verdict='inconclusive',
                         evidence=evidence_items(), client=client)
    assert plan['report_context']['truncated']


def test_batch_plans_merge_identical_proposals_and_review_each_source(monkeypatch):
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setenv('OLLAMA_NUM_CTX', '4096')
    monkeypatch.setenv('OLLAMA_NUM_PREDICT', '512')
    refs = [{**d3_reference(), 'id':f'D3-TEST{i}', 'text':'Definition: ' + 'example ' * 40}
            for i in range(20)]
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: refs)
    reviewed = []
    def client(messages, **_):
        ctx = json.loads(messages[1]['content'])
        if 'comparisons' in ctx:
            reviewed.extend(row['comparison_id'] for row in ctx['comparisons'])
            result = {'reviews':[{'comparison_id':row['comparison_id'],'supported':True,'reason':'Phù hợp.'}
                                 for row in ctx['comparisons']]}
        else:
            first = ctx['knowledge_guidance']['passages'][0]['id']
            result = {'summary':'Cần kiểm tra.', 'actions':[draft('Đối chiếu', '001', refs=[], guidance=[first])]}
        return {'message':{'content':json.dumps(result)},'done_reason':'stop'}
    plan = plan_response(alert={'rule':{}}, report={}, verdict='inconclusive', evidence=[], client=client)
    assert plan['reference_batches'] > 1 and len(plan['actions']) == 1
    assert plan['actions'][0]['id'] == 'A1'
    assert len(plan['actions'][0]['guidance_ids']) == plan['reference_batches']
    assert len(reviewed) == len(plan['actions'][0]['guidance_ids'])
    assert len(set(reviewed)) == len(reviewed)


def test_d3fend_plan_can_be_approved_and_simulated_only_in_temp_store(tmp_path, monkeypatch):
    from agents.response_store import ResponseStore, PlanConflict
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.delenv('RESPONSE_EXECUTION_MODE', raising=False)
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = json.dumps({'summary':'Kiểm tra.', 'actions':[
        draft('block_domain','tunnel.lab.local',guidance=['D3-DNSDL'])]})
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]},
                         verdict='malicious', evidence=evidence_items(),
                         client=fake_client(payload))
    store = ResponseStore(tmp_path / 'plans.sqlite3')
    history = RuntimeStore(str(tmp_path / 'runtime.sqlite3'))
    saved = store.create('alert-test','incident-test',plan)
    with pytest.raises(PlanConflict, match='Chưa có hành động'):
        store.execute(saved['id'],history,alert=dns_alert())
    store.decide(saved['id'],[saved['actions'][0]['id']],[],alert=dns_alert())
    result = store.execute(saved['id'],history,alert=dns_alert())
    assert result['executed'][0]['status'] == 'simulated'
    assert result['executed'][0]['knowledge_guidance']['kind'] == 'd3fend'
    assert result['executed'][0]['guidance_ids'] == ['D3-DNSDL']


def test_telegram_displays_d3fend_source_without_playbook(monkeypatch):
    from common.telegram_notifier import format_investigation_alert
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    payload = json.dumps({'summary':'Kiểm tra.', 'actions':[
        draft('block_domain','tunnel.lab.local',guidance=['D3-DNSDL'])]})
    plan = plan_response(alert=dns_alert(), report={'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':['EV-agg']}]},
                         verdict='malicious', evidence=evidence_items(),
                         client=fake_client(payload))
    message = format_investigation_alert({**dns_alert(), 'investigation_report':{'incident_id':'INV-1'},
        'grounded_response':{'status':'available','incident_id':'INV-1',**plan}})
    assert 'Nguồn: MITRE D3FEND' in message and '[D3-DNSDL]' in message
    assert 'PB-TEST' not in message


def test_automatic_d3fend_response_without_playbook_uses_d3fend_only(monkeypatch):
    import sys
    from types import ModuleType
    from api.app import analyze
    monkeypatch.setenv("SOC_AI_AUTO_RESPONSE_PLAN", "true")
    monkeypatch.setenv('AI_WORKFLOW', 'langgraph')
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    report = {'incident_id':'INV-1','verdict':'malicious','incident_type':'DNS tunneling',
              'investigation_engine':'adaptive_v2','findings':[{'statement':'Tín hiệu DNS','evidence_ids':['EV-agg']}],
              'tool_outcomes':[]}
    class FakeGraph:
        def __init__(self, *args, **kwargs): pass
        def run_alert(self, *args, **kwargs): return dict(report)
    class FakeAudit:
        def current(self, _): return {'id':'INV-1','summary':{'model_calls':1},'report':report}
        def evidence(self, _): raise AssertionError('raw evidence was loaded')
        def evidence_references(self, _):
            return [{k:e[k] for k in ('evidence_id','evidence_type')} for e in evidence_items()]
        def counts(self, _): return {'model':2}
        def call(self, *args): return args[-1]()
    payload = json.dumps({'summary':'Kiểm tra DNS.', 'actions':[
        draft('block_domain','tunnel.lab.local',guidance=['D3-DNSDL'])]})
    client = fake_client(payload)
    alert = dns_alert()
    fake_graph = ModuleType('agents.investigation_graph')
    fake_graph.InvestigationGraph = FakeGraph
    monkeypatch.setitem(sys.modules, 'agents.investigation_graph', fake_graph)
    with patch('agents.playbook_agent.select_playbook', return_value={'status':'not_found','actions':[]}) as select, \
         patch('common.ollama_client.chat_messages', client):
        _, proposal = analyze(alert, store=object(), audit=FakeAudit())
    assert select.called and proposal['status'] == 'not_found' and proposal['incident_id'] == 'INV-1'
    assert alert['grounded_response']['status'] == 'available'
    assert alert['grounded_response']['knowledge_guidance']['kind'] == 'd3fend'
    assert alert['_automatic_response_plan']['actions'][0]['status'] == 'proposed'


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv('WAZUH_WEBHOOK_TOKEN', 'test-only')
    monkeypatch.delenv('RESPONSE_EXECUTION_MODE', raising=False)
    app = create_app(str(tmp_path / 'runtime.sqlite3'), workers=False)
    with TestClient(app) as client:
        alert = dns_alert()
        app.state.store.accept(alert, False)
        audit = app.state.investigation_store
        incident = audit.create(alert['id'], {})['id']
        for item in evidence_items():
            audit.add_evidence(incident, item['source_record_id'], item['evidence_type'], item['data'], item['tool'], {})
        ids = [e['evidence_id'] for e in audit.evidence(incident)]
        agg = next(e['evidence_id'] for e in audit.evidence(incident) if e['evidence_type'] == 'aggregate')
        fim = next(e['evidence_id'] for e in audit.evidence(incident) if e['tool'] == 'search_file_changes')
        report = {'verdict': 'malicious', 'incident_type': 'DNS Tunneling', 'reasoning': 'r',
                  'findings':[{'statement':'Tín hiệu DNS', 'evidence_ids':[agg]},
                              {'statement':'Tệp bị sửa', 'evidence_ids':[fim]}]}
        audit.update(incident, {'node': 'completed', 'verdict': 'malicious'}, 'completed', report)
        saved = app.state.store.get(alert['id'])
        saved['investigation_report'] = {**report, 'incident_id': incident}
        saved['playbook_proposal'] = {**playbook(), 'incident_id': incident}
        with app.state.store.connect() as db:
            db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(saved), alert['id']))
        plan = json.dumps({'summary': 'Kế hoạch.', 'actions': [
            draft('block_domain', 'tunnel.lab.local', refs=[agg],guidance=['G2']),
            draft('disable_service', '/etc/systemd/system/net-helper.service', refs=[fim],guidance=['G3']),
            draft('kill_process', 'iodine', refs=[agg],guidance=['G4'])]})
        app.state.response_client = fake_client(plan)
        yield client, app, alert, incident, ids


def test_api_plan_approve_and_simulated_execution(api):
    client, app, alert, incident, _ = api
    origin = {'Origin': 'http://localhost:8100'}
    response = client.post(f"/api/alerts/{alert['id']}/response/plan", headers=origin)
    assert response.status_code == 201, response.text
    plan = response.json()
    assert plan['incident_id'] == incident and plan['status'] == 'proposed'
    assert plan['schema_version'] == 2
    assert all(not {'impact','phase','mitigation','command','rollback'} & a.keys() for a in plan['actions'])
    status = {a['action']: (a['id'], a['status']) for a in plan['actions']}
    assert status['kill_process'][1] == 'proposed'
    assert client.get(f"/api/alerts/{alert['id']}/response/plan").json()['id'] == plan['id']
    # Nothing approved yet -> nothing executes.
    assert client.post('/api/response/execute', json={'plan_id': plan['id']}, headers=origin).status_code == 409
    # An unknown action identifier cannot be approved.
    bad = client.post(f"/api/response/plans/{plan['id']}/decision", headers=origin,
                      json={'approve': ['A-unknown']})
    assert bad.status_code == 409
    ok = client.post(f"/api/response/plans/{plan['id']}/decision", headers=origin,
                     json={'approve': [status['block_domain'][0]], 'decline': [status['disable_service'][0]]})
    assert ok.status_code == 200 and ok.json()['status'] == 'reviewed'
    executed = client.post('/api/response/execute', json={'plan_id': plan['id']}, headers=origin).json()
    assert [r['action'] for r in executed['executed']] == ['block_domain']
    assert executed['executed'][0]['status'] == 'simulated' and executed['executed'][0]['mode'] == 'simulate'
    assert 'command' not in executed['executed'][0] and 'rollback' not in executed['executed'][0]
    after = {a['action']: a['status'] for a in executed['plan']['actions']}
    assert after == {'block_domain': 'simulated', 'disable_service': 'declined', 'kill_process': 'proposed'}
    history = client.get('/api/response/history').json()['history']
    assert [h['target'] for h in history] == ['tunnel.lab.local']
    assert history[0]['knowledge_guidance']['playbook_id']=='PB-TEST'
    assert history[0]['guidance_ids']==['G2'] and history[0]['knowledge_guidance']['passages'][0]['id']=='G2'
    assert RuntimeStore(app.state.store.path).load()['responses'][0]['approved_by'] == 'local-analyst'
    # A plan executes once.
    assert client.post('/api/response/execute', json={'plan_id': plan['id']}, headers=origin).status_code == 409


def test_api_records_only_explicit_choices_without_simulating(api):
    client, app, alert, incident, _ = api
    actions = [{'id':f'A{i}', 'action':f'Bước {i}', 'target':'001', 'reason':'Đối chiếu',
                'status':'proposed', 'guidance_ids':['G1'], 'evidence_ids':[]}
               for i in range(1, 33)]
    plan = app.state.response_store.create(alert['id'], incident, {
        'schema_version':2, 'actions':actions, 'knowledge_guidance':prepare_guidance(playbook())})
    declined = [f'A{i}' for i in range(2, 32)]
    response = client.post(f"/api/response/plans/{plan['id']}/decision", headers={'Origin':'http://localhost:8100'},
                           json={'approve':['A1'], 'decline':declined})
    assert response.status_code == 200, response.text
    saved = response.json()
    by_id = {item['id']:item['status'] for item in saved['actions']}
    assert by_id['A1'] == 'approved' and by_id['A32'] == 'proposed'
    assert all(by_id[item] == 'declined' for item in declined)
    assert saved['decisions'][-1]['approve'] == ['A1']
    assert saved['decisions'][-1]['decline'] == declined
    assert client.get('/api/response/history').json()['history'] == []


def test_api_d3fend_plan_without_playbook_and_can_be_reviewed(api, monkeypatch):
    client, app, alert, incident, _ = api
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    saved = app.state.store.get(alert['id'])
    saved['playbook_proposal'] = {'status':'not_found', 'incident_id':incident}
    with app.state.store.connect() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(saved), alert['id']))
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    agg = next(e['evidence_id'] for e in app.state.investigation_store.evidence(incident)
               if e['evidence_type'] == 'aggregate')
    payload = json.dumps({'summary':'Kiểm tra DNS.', 'actions':[
        draft('block_domain','tunnel.lab.local',refs=[agg],guidance=['D3-DNSDL'])]})
    app.state.response_client = fake_client(payload)
    origin = {'Origin':'http://localhost:8100'}
    with patch('agents.playbook_agent.select_playbook', side_effect=AssertionError('choice was repeated')), \
         patch.object(app.state.investigation_store, 'evidence', side_effect=AssertionError('raw evidence was loaded')):
        response = client.post(f"/api/alerts/{alert['id']}/response/plan", headers=origin)
    assert response.status_code == 201, response.text
    plan = response.json()
    assert plan['knowledge_guidance']['kind'] == 'd3fend' and 'playbook_id' not in plan['knowledge_guidance']
    assert plan['actions'][0]['status'] == 'proposed'
    assert client.post(f"/api/response/plans/{plan['id']}/decision", headers=origin,
                       json={'approve':[plan['actions'][0]['id']]}).status_code == 200
    executed = client.post('/api/response/execute', headers=origin, json={'plan_id':plan['id']})
    assert executed.status_code == 200 and executed.json()['executed'][0]['mode'] == 'simulate'
    assert client.get('/api/response/history').json()['history'][0]['knowledge_guidance']['kind'] == 'd3fend'


def test_current_investigation_does_not_load_previous_plan(api):
    client, app, alert, incident, _ = api
    old=app.state.response_store.create(alert['id'],'INV-older',{'actions':[]})
    assert old['id'] and incident != 'INV-older'
    assert client.get(f"/api/alerts/{alert['id']}/response/plan").status_code == 404


def test_legacy_plan_cannot_approve_or_simulate_agent_ip(api):
    client, app, alert, incident, _ = api
    guidance = prepare_guidance(playbook())
    action = {'id':'A1', 'action':'block_ip', 'target':AGENT['ip'], 'status':'proposed',
              'guidance_ids':['G1'], 'policy_reasons':[]}
    plan = app.state.response_store.create(alert['id'],incident,{'actions':[action], 'knowledge_guidance':guidance})
    displayed = client.get(f"/api/alerts/{alert['id']}/response/plan").json()
    assert displayed['actions'][0]['status'] == 'rejected'
    assert 'Agent' in displayed['actions'][0]['policy_reasons'][0]
    assert app.state.response_store.get(plan['id'])['actions'][0]['status'] == 'proposed'
    origin = {'Origin':'http://localhost:8100'}
    decision = client.post(f"/api/response/plans/{plan['id']}/decision",headers=origin,json={'approve':['A1']})
    assert decision.status_code == 409 and 'Agent' in decision.text
    # Even a legacy plan saved as approved cannot bypass the guard at execution.
    action['status'] = 'approved'
    approved = app.state.response_store.create(alert['id'],incident,{'actions':[action], 'knowledge_guidance':guidance})
    result = client.post('/api/response/execute',headers=origin,json={'plan_id':approved['id']})
    assert result.status_code == 409 and 'Agent' in result.text
    assert client.get('/api/response/history').json()['history'] == []


def test_api_refuses_live_mode_benign_verdict_and_missing_investigation(api, monkeypatch):
    client, app, alert, incident, ids = api
    origin = {'Origin': 'http://localhost:8100'}
    plan = client.post(f"/api/alerts/{alert['id']}/response/plan", headers=origin).json()
    first = next(a['id'] for a in plan['actions'] if a['status'] == 'proposed')
    client.post(f"/api/response/plans/{plan['id']}/decision", headers=origin, json={'approve': [first]})
    monkeypatch.setenv('RESPONSE_EXECUTION_MODE', 'live')
    assert client.post('/api/response/execute', json={'plan_id': plan['id']}, headers=origin).status_code == 501
    assert client.get('/api/response/history').json()['history'] == []
    # Analyst review overrides the model verdict: benign -> no plan.
    app.state.investigation_store.review(incident, 'benign', 'Hoạt động đã được xác nhận là kiểm thử nội bộ.', ids[:1])
    assert client.post(f"/api/alerts/{alert['id']}/response/plan", headers=origin).status_code == 409
    assert client.post('/api/alerts/WAZUH-unknown/response/plan', headers=origin).status_code == 404


def test_old_plan_without_guidance_cannot_be_approved_or_executed(api):
    client, app, alert, incident, _ = api
    origin={'Origin':'http://localhost:8100'}
    old=app.state.response_store.create(alert['id'],incident,{'actions':[
        {'id':'A1','action':'block_ip','target':'192.0.2.7','status':'approved'}]})
    decision=client.post(f"/api/response/plans/{old['id']}/decision",headers=origin,json={'approve':['A1']})
    assert decision.status_code==409 and 'playbook' in decision.text
    execution=client.post('/api/response/execute',headers=origin,json={'plan_id':old['id']})
    assert execution.status_code==409 and 'playbook' in execution.text


def test_plan_refuses_mismatched_investigation_source(api):
    client, app, alert, _, _ = api
    saved=app.state.store.get(alert['id'])
    saved['investigation_report']['incident_id']='INV-other'
    with app.state.store.connect() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(saved), alert['id']))
    response=client.post(f"/api/alerts/{alert['id']}/response/plan",headers={'Origin':'http://localhost:8100'})
    assert response.status_code==409 and 'lượt điều tra hiện tại' in response.text
    assert not app.state.response_client.calls


def test_response_chooses_playbook_again_for_a_new_investigation_run(api):
    client, app, alert, incident, _ = api
    saved=app.state.store.get(alert['id'])
    saved['playbook_proposal']={**playbook(),'playbook_id':'PB-OLD','incident_id':'INV-earlier'}
    with app.state.store.connect() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(saved), alert['id']))
    with patch('agents.playbook_agent.select_playbook',return_value=playbook()) as select:
        response=client.post(f"/api/alerts/{alert['id']}/response/plan",headers={'Origin':'http://localhost:8100'})
    assert response.status_code==201, response.text
    assert select.call_count==1 and response.json()['knowledge_guidance']['playbook_id']=='PB-TEST'
    stored=app.state.store.get(alert['id'])['playbook_proposal']
    assert stored['incident_id']==incident and stored['playbook_id']=='PB-TEST'


def test_playbook_endpoint_returns_choice_before_planning_and_reuses_it(api):
    client, app, alert, incident, _ = api
    saved=app.state.store.get(alert['id']);saved.pop('playbook_proposal')
    with app.state.store.connect() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(saved), alert['id']))
    choice={**playbook(),'selection':{'method':'ai','reason':'SCOPE khớp DNS tunneling'}}
    with patch('agents.playbook_agent.select_playbook',return_value=choice) as select:
        first=client.post(f"/api/alerts/{alert['id']}/response/playbook")
        again=client.post(f"/api/alerts/{alert['id']}/response/playbook")
        plan=client.post(f"/api/alerts/{alert['id']}/response/plan")
    assert first.status_code==200 and first.json()['playbook_id']=='PB-TEST'
    assert first.json()['incident_id']==incident and first.json()['selection']['reason']
    assert again.json()['selected_at']==first.json()['selected_at'] and select.call_count==1
    assert plan.status_code==201 and plan.json()['playbook_selection']['playbook_id']=='PB-TEST'


def test_response_reports_unavailable_knowledge_without_calling_model(api):
    client, app, alert, incident, _ = api
    saved=app.state.store.get(alert['id']);saved['playbook_proposal']={'status':'not_found','incident_id':incident}
    with app.state.store.connect() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(saved), alert['id']))
    with patch('agents.playbook_agent.select_playbook',side_effect=AssertionError('choice was repeated')):
        response=client.post(f"/api/alerts/{alert['id']}/response/plan",headers={'Origin':'http://localhost:8100'})
    assert response.status_code==409 and 'playbook' in response.text.lower()
    assert not app.state.response_client.calls


def test_d3fend_plan_shows_selected_playbook_but_cites_d3fend_only(api, monkeypatch):
    client, app, alert, incident, _ = api
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    agg = next(e['evidence_id'] for e in app.state.investigation_store.evidence(incident)
               if e['evidence_type'] == 'aggregate')
    plan_json = json.dumps({'summary':'Kế hoạch.', 'actions':[
        draft('Lọc domain', 'tunnel.lab.local', refs=[agg], guidance=['D3-DNSDL'])]})
    review_json = json.dumps({'reviews':[{'comparison_id':'C1','supported':True,'reason':'Khớp.'}]})
    class Client:
        def __init__(self): self.calls=[]
        def __call__(self, messages, **kwargs):
            self.calls.append(messages)
            return {'message':{'content':plan_json if len(self.calls)==1 else review_json}}
    app.state.response_client = Client()
    origin = {'Origin':'http://localhost:8100'}
    response = client.post(f"/api/alerts/{alert['id']}/response/plan", headers=origin)
    assert response.status_code == 201, response.text
    plan = response.json()
    assert plan['knowledge_guidance']['kind'] == 'd3fend'
    assert plan['playbook_selection']['status'] == 'matched' and plan['playbook_selection']['playbook_id'] == 'PB-TEST'
    sent = app.state.response_client.calls[0][1]['content']
    assert 'Filter the domain.' not in sent and 'D3-DNSDL' in sent
    assert plan['actions'][0]['status'] == 'proposed'


def test_running_response_job_is_visible_after_reload_and_blocks_duplicates(api):
    client, app, alert, _, _ = api
    origin = {'Origin':'http://localhost:8100'}
    url = f"/api/alerts/{alert['id']}/response/"
    assert client.get(url + 'status').json() == {'running': False, 'stage': None, 'started': None, 'last_error': None}
    # A plan still being drafted by an earlier request (e.g. before the page reloaded).
    app.state.response_jobs[alert['id']] = {'stage': 'plan', 'started': 1.0}
    status = client.get(url + 'status').json()
    assert status['running'] is True and status['stage'] == 'plan'
    for step in ('playbook', 'plan'):
        response = client.post(url + step, headers=origin)
        assert response.status_code == 409 and 'tự hiển thị' in response.text
    assert not app.state.response_client.calls
    app.state.response_jobs.clear()


def test_stored_playbook_choice_is_readable_without_model_call(api):
    client, app, alert, _, _ = api
    response = client.get(f"/api/alerts/{alert['id']}/response/playbook")
    assert response.status_code == 200 and response.json()['playbook_id'] == 'PB-TEST'
    assert not app.state.response_client.calls


def test_failed_plan_is_reported_by_status_and_job_is_released(api, monkeypatch):
    client, app, alert, _, _ = api
    monkeypatch.setenv('RESPONSE_GUIDANCE_MODE', 'd3fend')
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [d3_reference()])
    class Broken:
        calls = []
        def __call__(self, messages, **kwargs):
            return {'message':{'content':'not json'}}
    app.state.response_client = Broken()
    url = f"/api/alerts/{alert['id']}/response/"
    assert client.post(url + 'plan', headers={'Origin':'http://localhost:8100'}).status_code == 502
    status = client.get(url + 'status').json()
    assert status['running'] is False and status['last_error']['stage'] == 'plan'
