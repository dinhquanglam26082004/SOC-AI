"""Alert-type tool routing and deterministic DNS-tunneling evidence (regression for the
19/11/2026 demo: noisy PTR/NTP lookups hid the tunnel queries from the model)."""
import json

import pytest

from agents.investigation_graph import InvestigationGraph
from agents.investigation_profiles import (baseline_calls, classify, parent_domain, tools_for)
from agents.investigation_store import InvestigationStore
from agents.investigation_tools import MODELS, definitions
from common.event_store import EventStore
from wazuh_integration.mapper import map_wazuh_alert

GATEWAY = '192.168.19.2'
TUNNEL_SERVER = '192.168.19.130'
VICTIM = '192.168.19.129'


@pytest.fixture
def tunnel_lab(tmp_path, monkeypatch):
    monkeypatch.setenv('AI_GRAPH_PROGRESS_MODE', 'true')
    monkeypatch.delenv('AI_TOOL_ROUTING', raising=False)
    store = EventStore(tmp_path / 'events.db')
    audit = InvestigationStore(tmp_path / 'audit.db')
    seq = [0]

    def dns(minute, second, query, qtype, resp=TUNNEL_SERVER, rule=None):
        seq[0] += 1
        raw = {'id': str(seq[0]), 'timestamp': f'2026-11-19T09:{minute:02}:{second:02}Z',
               'agent': {'id': '001', 'name': 'ubuntu-agent', 'ip': VICTIM}, 'manager': {'name': 'soc-manager'},
               'rule': rule or {'id': '100121', 'level': 3, 'description': 'Zeek DNS', 'groups': ['zeek', 'zeek_telemetry']},
               'location': '/opt/zeek/logs/current/dns.log', '_soc_stream': 'archives',
               'data': {'uid': f'C{seq[0]}', 'id': {'orig_h': VICTIM, 'orig_p': '5000', 'resp_h': resp, 'resp_p': '53'},
                        'proto': 'udp', 'query': query, 'qtype_name': qtype, 'rcode_name': 'NOERROR'}}
        record = map_wazuh_alert(raw)
        store.accept(record, False)
        return record

    # Noise first (older): reverse lookups and NTP to the gateway, like the real demo.
    for i in range(12):
        dns(25, i, f'{i}.19.168.192.in-addr.arpa', 'PTR', resp=GATEWAY)
        dns(26, i, 'ntp.ubuntu.com', 'A', resp=GATEWAY)
    # Tunnel traffic: many distinct random labels under one parent domain.
    for i in range(40):
        dns(32, i, f'yrb{i:03x}q.tunnel.lab.local', 'NULL')
        dns(32, i + 1, f'ytb{i:03x}z.tunnel.lab.local', 'TXT')
    trigger = dns(33, 5, 'vaaaakaswii.tunnel.lab.local', 'NULL', rule={
        'id': '100181', 'level': 7, 'description': 'Zeek DNS: nhieu query NULL',
        'groups': ['zeek', 'network', 'zeek_detection', 'zeek_dns_anomaly'],
        'mitre': {'id': ['T1071.004'], 'tactic': ['Command and Control'], 'technique': ['DNS']}})
    return store, audit, trigger


def test_classification_does_not_route_tools(tunnel_lab):
    *_, trigger = tunnel_lab
    assert classify(trigger) == 'dns_tunneling'
    assert set(tools_for(trigger, list(MODELS))) == set(MODELS) - {'get_alert'}


def test_routing_can_be_disabled(tunnel_lab, monkeypatch):
    *_, trigger = tunnel_lab
    monkeypatch.setenv('AI_TOOL_ROUTING', 'false')
    assert set(tools_for(trigger, list(MODELS))) == set(MODELS) - {'get_alert'}
    assert baseline_calls(trigger, '2026-11-19T09:18:05Z', '2026-11-19T09:48:05Z') == []


def test_unknown_alert_keeps_full_tool_set():
    alert = {'rule': {'id': '99999', 'groups': ['custom']}}
    assert classify(alert) is None
    assert set(tools_for(alert, list(MODELS))) == set(MODELS) - {'get_alert'}


@pytest.mark.parametrize('routing', ['true', 'false'])
def test_rootkit_rule_521_offers_runbook(routing, monkeypatch):
    monkeypatch.setenv('AI_TOOL_ROUTING', routing)
    alert = {'source': 'wazuh', 'rule': {'id': '521', 'groups': ['rootcheck']}}
    offered = tools_for(alert, list(MODELS))
    assert 'search_runbook' in offered
    assert 'search_rootkit_evidence' in offered


@pytest.mark.parametrize(('rule', 'expected'), [
    ({'id': '101200', 'level': 5, 'description': 'Linux account created',
      'groups': ['account_management']}, 'account_management'),
    ({'id': '5901', 'level': 8, 'description': 'New group added to the system.',
      'groups': ['syslog']}, 'account_management'),
    ({'id': '101201', 'level': 10, 'description': 'Linux account added to sudo group',
      'groups': ['account_management', 'privilege_escalation']}, 'account_management'),
])
def test_linux_account_classification_does_not_route(rule, expected):
    alert = {'rule': rule}
    assert classify(alert) == expected
    assert set(tools_for(alert, list(MODELS))) == set(MODELS) - {'get_alert'}


def test_no_automatic_account_baseline():
    alert = {'rule': {'id': '5901'}}
    assert baseline_calls(alert, '2026-11-20T07:45:00Z', '2026-11-20T08:15:00Z') == []


@pytest.mark.parametrize('query,expected', [
    ('vaaaakaswii.tunnel.lab.local', 'tunnel.lab.local'),
    ('abc.example.com.', 'example.com'),
    ('example.com', 'example.com'),
    ('1.19.168.192.in-addr.arpa', None),
    ('localhost', None), (None, None)])
def test_parent_domain(query, expected):
    assert parent_domain(query) == expected


def test_parent_domain_skips_multiple_escaped_zeek_payload_labels():
    query = '.'.join([r'\xd3' * 40, r'\xe5' * 40, r'\xf9' * 40, 'tunnel', 'lab', 'local'])
    assert len(query) > 253
    assert parent_domain(query) == 'tunnel.lab.local'
    assert parent_domain(r'payload.\xd3.\xe5') is None
    assert parent_domain('payload.invalid..example.com') is None


def test_no_automatic_dns_baseline():
    alert = {'rule': {'id': '100181'}}
    assert baseline_calls(alert, '2026-11-19T09:18:05Z', '2026-11-19T09:48:05Z') == []


def test_dns_tools_run_with_multi_label_escaped_trigger(tunnel_lab):
    from agents.investigation_tools import LocalTools
    store, audit, trigger = tunnel_lab
    query = '.'.join([r'\xd3' * 40, r'\xe5' * 40, r'\xf9' * 40, 'tunnel', 'lab', 'local'])
    trigger = {**trigger, 'zeek_data': {**trigger['zeek_data'], 'query': query}}
    incident = audit.create(trigger['id'], {})['id']
    tools = LocalTools(store, audit, incident, trigger)
    domain = parent_domain(query)
    calls = [('summarize_dns_activity', {'domain': domain, 'since': tools.since, 'until': tools.until}),
             ('search_zeek_dns', {'domain_suffix': domain, 'limit': 100}),
             ('compare_dns_baseline', {'domain': domain, 'baseline_since': '2026-11-19T09:23:05Z',
                 'baseline_until': '2026-11-19T09:33:05Z', 'since': '2026-11-19T09:33:05Z',
                 'until': '2026-11-19T09:43:05Z'})]
    results = [tools.execute(name, args) for name, args in calls]
    assert all(result['status'] in {'ok', 'truncated'} for result in results)
    assert results[0]['summary']['scope']['domain'] == 'tunnel.lab.local'
    assert results[0]['summary']['matched_records'] == 81
    assert results[1]['total_matched'] == 81


def test_dns_suffix_and_qtype_filters_exclude_gateway_noise(tunnel_lab):
    store, audit, trigger = tunnel_lab
    from agents.investigation_tools import LocalTools
    incident = audit.create(trigger['id'], {})['id']
    tools = LocalTools(store, audit, incident, trigger)
    unfiltered = tools.execute('search_zeek_dns', {'ip': VICTIM, 'limit': 20})
    assert all('in-addr.arpa' in i['dns']['query'] or 'ntp' in i['dns']['query'] for i in unfiltered['items'])
    filtered = tools.execute('search_zeek_dns', {'ip': VICTIM, 'domain_suffix': 'tunnel.lab.local', 'limit': 100})
    assert filtered['total_matched'] == 81
    assert all(i['dns']['query'].endswith('.tunnel.lab.local') for i in filtered['items'])
    nulls = tools.execute('search_zeek_dns', {'domain_suffix': 'tunnel.lab.local', 'qtype_name': 'null'})
    assert nulls['total_matched'] == 41
    # Suffix is label-boundary safe and not a LIKE pattern.
    assert tools.execute('search_zeek_dns', {'domain_suffix': 'lab.local_'})['status'] == 'empty'
    assert tools.execute('search_zeek_dns', {'domain_suffix': 'nnel.lab.local'})['status'] == 'empty'


def test_graph_no_rule_driven_collection_before_model(tunnel_lab):
    store, audit, trigger = tunnel_lab
    seen = {}
    def client(messages, **kwargs):
        incident = audit.current(trigger['id'])['id']
        if kwargs.get('schema'):
            refs = [e['evidence_id'] for e in audit.evidence(incident) if e['evidence_type'] == 'trigger']
            return {'message': {'content': json.dumps({
                'incident_type': 'DNS anomaly', 'verdict': 'inconclusive', 'confidence': .5,
                'reasoning': 'Cảnh báo cần được xác minh.',
                'findings': [{'statement': 'Có cảnh báo DNS.', 'evidence_ids': refs[:1]}],
                'hypotheses': [], 'unknowns': ['Chưa xác định nguyên nhân.'],
                'recommendations': ['Kiểm tra bằng chứng bổ sung.']})}, 'done_reason': 'stop'}
        seen.setdefault('tools', [t['function']['name'] for t in kwargs.get('tools') or []])
        seen.setdefault('context', json.loads(messages[1]['content']))
        seen.setdefault('kinds', [e['evidence_type'] for e in audit.evidence(incident)])
        return {'message': {'content': json.dumps({'hypotheses': [], 'need_more': False, 'question': ''})}}
    report = InvestigationGraph(store, audit, client=client).run_alert(trigger)
    assert not any(o.get('automatic') for o in report['tool_outcomes'])
    assert seen['kinds'] == ['trigger']
    assert 'alert_profile' not in seen['context']
    assert set(seen['tools']) == set(MODELS) - {'get_alert'}
