import asyncio
from copy import deepcopy
import json
import socket
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
import urllib.error

import pytest
from fastapi.testclient import TestClient
from api.app import create_app, ai_worker
from common.event_store import EventStore, QueueFull
from common.runtime_store import RuntimeStore
from wazuh_integration.mapper import map_wazuh_alert, ai_eligible
from wazuh_integration.spool import Spool, integration
from wazuh_integration.forwarder import deliver, write_status


@pytest.fixture
def event():
    # Synthetic Wazuh fixtures are test-only; they are never presented as live traffic.
    return {'id': '1725000.123', 'timestamp': '2026-10-20T08:00:00+07:00',
            'agent': {'id': '007', 'name': 'win-agent', 'ip': '192.0.2.7'},
            'manager': {'name': 'soc-manager'},
            'rule': {'id': '550', 'level': 3, 'description': 'File changed', 'groups': ['syscheck']},
            'syscheck': {'path': 'C:\\SOC-Lab\\watched\\hello.txt', 'event': 'modified'}}


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    monkeypatch.setenv('WAZUH_WEBHOOK_TOKEN', 'test-only-token')
    monkeypatch.setenv('WAZUH_ENABLED', 'true')
    monkeypatch.setenv('WAZUH_AI_MIN_LEVEL', '7')
    monkeypatch.setenv('WAZUH_AI_GROUP_ALLOWLIST', 'syscheck')
    monkeypatch.setenv('WAZUH_AI_RULE_ALLOWLIST', '')
    monkeypatch.setenv('AI_MAX_CONCURRENCY', '1')


def test_fim_mapping_and_no_attacker_inference(event):
    r = map_wazuh_alert(event)
    assert r['source'] == 'wazuh' and r['src_ip'] is None and r['dst_ip'] is None
    assert r['timestamp'] == '2026-10-20T01:00:00Z'
    assert r['raw_event'] == event and r['file_event'] == 'modified'
    assert not ai_eligible(r)
    event['syscheck']['path'] = '/tmp/soc-lab/hello.txt'
    assert map_wazuh_alert(event)['file_path'].startswith('/tmp/')


def test_wazuh_statistics_rule_without_description_is_retained_as_log(event):
    event['rule']={'id':'11','level':4,'groups':['stats']}
    event['location']='/opt/zeek/logs/current/conn.log'
    event['full_log']='The average number of logs between 3:00 and 4:00 is 69. We reached 1320.'
    record=map_wazuh_alert(event)
    assert record['rule']['description']=='Wazuh log volume statistics'
    assert 'description' not in record['raw_event']['rule']
    assert record['event_kind']=='telemetry' and not ai_eligible(record)


def test_suspicious_package_rule_is_low_alert_but_regular_dpkg_stays_telemetry(tmp_path, event, monkeypatch):
    monkeypatch.setenv('WAZUH_AI_MIN_LEVEL', '7')
    event.update(location='/var/log/dpkg.log',
                 full_log='2026-11-27 14:42:23 status installed iodine:amd64 0.7.0-10',
                 data={'dpkg_status': 'status installed', 'package': 'iodine', 'arch': 'amd64', 'version': '0.7.0-10'})
    event['rule'] = {'id': '101210', 'level': 5, 'description': 'Installed iodine',
                     'groups': ['syslog', 'dpkg', 'config_changed', 'soc_package_review']}
    mapped = map_wazuh_alert(event)
    assert mapped['event_kind'] == 'alert' and mapped['severity'] == 'LOW'
    assert mapped['ai_allowed'] and not ai_eligible(mapped)
    store = EventStore(tmp_path / 'runtime.db')
    saved, _ = store.accept(mapped, ai_eligible(mapped))
    assert saved['ai_status'] == 'skipped' and store.retry(saved['id'])
    event['rule'] = {'id': '2902', 'level': 7, 'description': 'Installed package', 'groups': ['syslog', 'dpkg']}
    assert map_wazuh_alert(event)['event_kind'] == 'telemetry'


@pytest.mark.parametrize('change', [
    {'id': '2902'}, {'level': 7}, {'groups': ['syslog', 'dpkg']},
])
def test_package_exception_does_not_promote_other_rules(event, change):
    event['location'] = '/var/log/dpkg.log'
    event['rule'] = {'id': '101210', 'level': 5, 'description': 'Package review',
                     'groups': ['syslog', 'dpkg', 'soc_package_review'], **change}
    assert map_wazuh_alert(event)['event_kind'] == 'telemetry'


def test_windows_evidence_and_optional_fields(event):
    event.pop('syscheck')
    event['data'] = {'win': {'system': {'eventID': '4625'}, 'eventdata': {'targetUserName': 'soc-lab-user', 'ipAddress': '198.51.100.8'}}}
    r = map_wazuh_alert(event)
    assert r['src_ip'] == '198.51.100.8' and r['username'] == 'soc-lab-user'
    assert r['event_id'] == '4625' and r['file_path'] is None
    event.pop('data')
    assert map_wazuh_alert(event)['process'] is None


@pytest.mark.parametrize('change', [{'rule': {}}, {'agent': None}, {'timestamp': 'nonsense'}, {'rule': {'id': '1', 'description': 'x', 'level': 99}}])
def test_mapper_rejects_malformed(event, change):
    event.update(change)
    with pytest.raises((ValueError, TypeError)):
        map_wazuh_alert(event)


def test_filters_are_independent(event, monkeypatch):
    event['rule']['groups'] = ['authentication_failed']
    assert not ai_eligible(map_wazuh_alert(event))
    monkeypatch.setenv('WAZUH_AI_RULE_ALLOWLIST', '550')
    assert not ai_eligible(map_wazuh_alert(event))
    event['rule']['level'] = 7
    assert ai_eligible(map_wazuh_alert(event))


def test_webhook_auth_durable_async_and_restart_dedup(tmp_path, event):
    event['rule']['level'] = 7
    path = tmp_path / 'runtime.db'
    headers = {'X-Webhook-Token': 'test-only-token'}
    app = create_app(path, workers=False)
    with TestClient(app) as c, patch('api.app.analyze', side_effect=AssertionError('must not wait for LLM')):
        assert c.post('/wazuh', json=event).status_code == 401
        assert c.post('/wazuh', json=event, headers={'X-Webhook-Token': 'wrong'}).status_code == 401
        response = c.post('/wazuh', json=event, headers=headers)
        assert response.status_code == 202 and response.json()['durable']
        assert len(EventStore(path).list_events()) == 1  # independent DB reader before client receives another request
        assert c.post('/wazuh', json=event, headers=headers).json()['duplicate']
        assert app.state.store.queue_stats() == {'queued': 1}
        assert c.get('/api/alerts').json()['metrics']['total'] == 1
        # Execution requires an analyst-approved plan; an unknown plan executes nothing.
        assert c.post('/api/response/execute', json={'plan_id': 'RP-missing'}).status_code == 404
        for old in ('/zeek', '/webhook', '/api/demo/stream-5min/start'):
            assert c.post(old, json=event).status_code == 404
    with TestClient(create_app(path, workers=False)) as c:
        assert c.post('/wazuh', json=event, headers=headers).json()['duplicate']
        assert c.get('/api/cases').json()['cases'] == []
        assert c.app.state.store.queue_stats() == {'queued': 1}


def test_investigation_list_includes_older_job_outside_recent_alerts(tmp_path, event):
    path = tmp_path / 'runtime.db'
    store = EventStore(path)
    high = deepcopy(event)
    high['id'] = 'old-high'
    high['rule'] = {'id': '100156', 'level': 12, 'description': 'DNS tunnel',
                    'groups': ['zeek_detection', 'zeek_dns_tunneling']}
    high['location'] = '/opt/zeek/logs/current/dns.log'
    high['data'] = {'query': 'long.example.test', 'qtype_name': 'NULL'}
    record = map_wazuh_alert(high)
    store.accept(record, True)
    assert store.finish(store.claim(), error='test-model-error')
    for i in range(110):
        noise = deepcopy(event)
        noise['id'] = f'noise-{i}'
        store.accept(map_wazuh_alert(noise), False)
    with TestClient(create_app(path, workers=False)) as client:
        assert record['id'] not in [x['id'] for x in client.get('/api/alerts').json()['alerts']]
        page = client.get('/api/investigation-alerts?limit=1').json()
        assert page['total'] == 1 and page['next_offset'] is None
        assert page['alerts'][0]['id'] == record['id']
        assert page['alerts'][0]['ai_status'] == 'failed'


def test_payload_and_queue_backpressure(tmp_path, event, monkeypatch):
    monkeypatch.setenv('WAZUH_MAX_PAYLOAD_BYTES', '20')
    with TestClient(create_app(tmp_path / 'a.db', workers=False)) as c:
        assert c.post('/wazuh', json=event, headers={'X-Webhook-Token': 'test-only-token'}).status_code == 413
    s = EventStore(tmp_path / 'b.db', max_jobs=0)
    with pytest.raises(QueueFull):
        s.accept(map_wazuh_alert(event), True)
    assert s.list_events() == []
    r, _ = s.accept(map_wazuh_alert(event), False)
    assert r['ai_status'] == 'skipped'


def test_migration_retains_source_cases_and_responses(tmp_path):
    path = tmp_path / 'old.db'
    original = {'alerts': {'old': {'id': 'old', 'source': 'legacy-source'}}, 'cases': {'C1': {'id': 'C1', 'notes': 'retained'}}, 'responses': [{'action': 'old record'}]}
    RuntimeStore(path).save(original)
    s = EventStore(path)
    assert s.get('old')['source'] == 'legacy-source'
    assert s.list_cases() == list(original['cases'].values())
    assert RuntimeStore(path).load() == original
    assert len(EventStore(path).list_events()) == 1


def test_failed_ai_survives_recovery_no_fake_report(tmp_path, event):
    s = EventStore(tmp_path / 'a.db')
    r, _ = s.accept(map_wazuh_alert(event), True)
    running = s.claim()
    assert running['ai_status'] == 'running'
    s.recover()
    assert s.get(r['id'])['ai_status'] == 'queued'
    s.finish(s.claim(), 'Ollama/RAG unavailable')
    result = s.get(r['id'])
    assert result['ai_status'] == 'failed' and result['raw_event'] == event
    assert 'investigation_report' not in result
    with s.connect() as db:
        db.execute('UPDATE ai_jobs SET updated=0')
    assert s.retry(r['id']) and not s.retry(r['id'])


def test_manual_investigation_can_restart_skipped_and_completed_alert(tmp_path, event):
    app=create_app(tmp_path/'events.db',workers=False)
    with TestClient(app) as client:
        stored,_=app.state.store.accept(map_wazuh_alert(event),False)
        url='/api/alerts/'+stored['id']+'/investigate'
        assert stored['ai_status']=='skipped'
        first=client.post(url)
        assert first.status_code==202 and first.json()['queued'] is True
        assert client.post(url).json()['queued'] is False
        running=app.state.store.claim()
        assert app.state.store.finish(running)
        second=client.post(url)
        assert second.status_code==202 and second.json()['queued'] is True
        assert app.state.store.get(stored['id'])['ai_status']=='queued'
        with app.state.store.connect() as db:
            assert db.execute('SELECT attempts FROM ai_jobs WHERE event_id=?',
                              (stored['id'],)).fetchone()[0]==0


def test_worker_service_failure(tmp_path, event):
    async def run():
        from types import SimpleNamespace
        s = EventStore(tmp_path / 'worker.db')
        r, _ = s.accept(map_wazuh_alert(event), True)
        app = SimpleNamespace(state=SimpleNamespace(store=s, ai_slots=asyncio.Semaphore(1)))
        with patch('api.app.analyze', side_effect=RuntimeError('RAG unavailable')):
            task = asyncio.create_task(ai_worker(app))
            for _ in range(100):
                await asyncio.sleep(.01)
                if s.get(r['id'])['ai_status'] == 'failed':
                    break
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert s.get(r['id'])['ai_status'] == 'failed'
        assert 'investigation_report' not in s.get(r['id'])
    asyncio.run(run())


def test_spool_restart_http_retry_and_deadletter(tmp_path, event):
    path = tmp_path / 'spool.db'
    s = Spool(path)
    s.put(event)
    # unavailable backend: the durable payload remains after process restart
    deliver(s, 'http://127.0.0.1:1/wazuh', 'test', timeout=.1)
    s = Spool(path)
    assert s.stats()['pending'] == 1
    class Handler(BaseHTTPRequestHandler):
        code = 202
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            self.send_response(self.code)
            self.end_headers()
            self.wfile.write(b'{"durable":true}')
        def log_message(self, *args):
            pass
    server = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with s.connect() as db:
            db.execute('UPDATE queue SET next_try=0')
        target = f'http://127.0.0.1:{server.server_port}/wazuh'
        deliver(s, target, 'test')
        assert s.stats()['pending'] == 0 and s.stats()['sent'] == 1
        s.put(event)
        Handler.code = 401
        deliver(s, target, 'test')
        assert s.stats()['dead_letter'] == 1
        with s.connect() as db:
            job_id = db.execute('SELECT id FROM queue').fetchone()[0]
        s.replay(job_id)
        Handler.code = 202
        deliver(s, target, 'test')
        assert s.stats()['sent'] == 2
    finally:
        server.shutdown()
        server.server_close()


def test_forwarder_receipts_timeout_and_recovery(tmp_path, event):
    spool = Spool(tmp_path / 'queue.db')

    class Reply:
        status = 202
        def __init__(self, body): self.body = body
        def __enter__(self): return self
        def __exit__(self, *_): return False
        def read(self, _): return self.body

    def send(reply):
        spool.put(event)
        with patch('wazuh_integration.forwarder.urllib.request.urlopen', return_value=Reply(reply)):
            assert deliver(spool, 'http://test.invalid/wazuh', 'test')

    send(b'{"durable":true}')
    assert spool.stats()['sent'] == 1
    # A deliberate filter is explicitly acknowledged but never mislabelled durable.
    send(b'{"filtered":true,"durable":false}')
    assert spool.stats()['sent'] == 2

    spool.put(event)
    for body in (b'{"durable":false}', b'[]', b'not-json'):
        with patch('wazuh_integration.forwarder.urllib.request.urlopen', return_value=Reply(body)):
            assert deliver(spool, 'http://test.invalid/wazuh', 'test')
        with spool.connect() as db:
            row = db.execute('SELECT error,attempts FROM queue').fetchone()
            assert row['error'] == 'invalid_receipt'
            db.execute('UPDATE queue SET next_try=0')
    with patch('wazuh_integration.forwarder.urllib.request.urlopen', side_effect=socket.timeout()):
        deliver(spool, 'http://test.invalid/wazuh', 'test')
    with spool.connect() as db:
        assert db.execute('SELECT error FROM queue').fetchone()[0] == 'transport_timeout'
        db.execute('UPDATE queue SET next_try=0')
    with patch('wazuh_integration.forwarder.urllib.request.urlopen',
               side_effect=urllib.error.URLError(ConnectionRefusedError())):
        deliver(spool, 'http://test.invalid/wazuh', 'test')
    with spool.connect() as db:
        assert db.execute('SELECT error FROM queue').fetchone()[0] == 'connection_error'
        db.execute('UPDATE queue SET next_try=0')
    with patch('wazuh_integration.forwarder.urllib.request.urlopen', return_value=Reply(b'{"durable":true}')):
        deliver(spool, 'http://test.invalid/wazuh', 'test')
    assert spool.stats()['pending'] == 0 and spool.stats()['sent'] == 3


def test_integration_error_marker_is_independent_of_delivery(tmp_path):
    spool = Spool(tmp_path / 'queue.db')
    marker = tmp_path / 'integration-error'
    marker.write_text('prior integration failure')
    status = tmp_path / 'status.json'
    write_status(spool, status)
    assert json.loads(status.read_text())['integration_error'] is True
    assert json.loads(status.read_text())['state'] == 'error'
    marker.unlink()
    write_status(spool, status)
    assert json.loads(status.read_text())['state'] == 'running'


def test_spool_capacity_and_integration_ack(tmp_path, event, monkeypatch):
    path = tmp_path / 'queue.db'
    monkeypatch.setenv('WAZUH_SPOOL_PATH', str(path))
    alert = tmp_path / 'alert.json'
    alert.write_text(json.dumps(event))
    integration(alert)
    assert Spool(path).stats()['pending'] == 1
    with pytest.raises(RuntimeError):
        Spool(path, max_bytes=1).put(event)
    assert Spool(path).stats()['pending'] == 1


def test_missing_token_fails_startup(tmp_path, monkeypatch):
    monkeypatch.setenv('WAZUH_WEBHOOK_TOKEN', '')
    with pytest.raises(RuntimeError, match='WAZUH_WEBHOOK_TOKEN'):
        with TestClient(create_app(tmp_path / 'missing.db', workers=False)):
            pass


def test_invalid_payload_and_store_failure_not_acknowledged(tmp_path, event):
    with TestClient(create_app(tmp_path / 'http.db', workers=False)) as c:
        headers = {'X-Webhook-Token': 'test-only-token'}
        assert c.post('/wazuh', json={}, headers=headers).status_code == 422
        with patch.object(c.app.state.store, 'accept', side_effect=OSError('disk unavailable')):
            assert c.post('/wazuh', json=event, headers=headers).status_code == 503
        assert c.get('/api/alerts').json()['metrics']['total'] == 0


def test_concurrent_duplicate_is_single_job(tmp_path, event):
    from concurrent.futures import ThreadPoolExecutor
    s = EventStore(tmp_path / 'concurrent.db')
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: s.accept(map_wazuh_alert(deepcopy(event)), True), range(12)))
    assert sum(not duplicate for _, duplicate in results) == 1
    assert len(s.list_events()) == 1 and s.queue_stats() == {'queued': 1}


def test_context_cites_only_visible_documents(monkeypatch):
    from common.knowledge_context import bounded_context
    monkeypatch.setenv('AI_CONTEXT_CHARS', '100')
    context, citations = bounded_context([{'text': 'x' * 150, 'metadata': {'source': 'one'}}, {'text': 'y' * 100, 'metadata': {'source': 'two'}}])
    assert len(context) <= 100 and citations == [{'source': 'one'}]
from copy import deepcopy
from wazuh_integration.mapper import map_wazuh_alert, ai_eligible

def test_exact_zeek_duplicate_from_archive_and_alert(event):
    event.update(location='/opt/zeek/logs/current/conn.log',full_log='{"uid":"C1","ts":42}',data={'uid':'C1'})
    event['rule']={'id':'100142','level':8,'description':'Suspected DoS','groups':['zeek_detection']}
    archive=deepcopy(event);archive['_soc_stream']='archives';archive['id']='different-manager-id'
    first=map_wazuh_alert(event);second=map_wazuh_alert(archive)
    assert first['id']==second['id'] and ai_eligible(first)
    other=deepcopy(archive);other['data']['uid']='C2';other['full_log']='{"uid":"C2","ts":42}'
    assert map_wazuh_alert(other)['id']!=first['id']
    other=deepcopy(archive);other['rule']['id']='100143'
    assert map_wazuh_alert(other)['id']!=first['id']
    other=deepcopy(archive);other['timestamp']='2026-10-20T08:01:00+07:00'
    assert map_wazuh_alert(other)['id']!=first['id']


@pytest.mark.parametrize('level', [5, 7])
def test_dns_100154_is_visible_and_can_be_investigated_manually(tmp_path, event, level):
    event.update(location='/opt/zeek/logs/current/dns.log',
                 full_log='{"uid":"C-DNS","query":"long.example"}',
                 data={'uid': 'C-DNS', 'query': 'long.example', 'qtype_name': 'NULL'})
    event['rule'] = {'id': '100154', 'level': level, 'description': 'Long DNS label',
                     'groups': ['zeek', 'zeek_telemetry', 'zeek_dns_anomaly']}
    archive = deepcopy(event)
    archive['_soc_stream'] = 'archives'
    archive['id'] = 'different-manager-id'
    alert, archived = map_wazuh_alert(event), map_wazuh_alert(archive)
    assert alert['event_kind'] == 'alert' and alert['ai_allowed']
    assert alert['severity'] == ('LOW' if level == 5 else 'MEDIUM')
    assert not ai_eligible(alert) and not ai_eligible(archived)
    assert alert['id'] == archived['id']

    store = EventStore(tmp_path / 'runtime.db')
    stored, duplicate = store.accept(archived, ai_eligible(archived))
    assert not duplicate and stored['ai_status'] == 'skipped'
    assert 'manual' in stored['ai_skip_reason']
    assert store.accept(alert, ai_eligible(alert))[1]
    assert len(store.list_events()) == 1 and store.queue_stats() == {}
    assert store.retry(stored['id'])
    assert store.queue_stats() == {'queued': 1}


@pytest.mark.parametrize('change', [
    {'rule_id': '100155'}, {'log_type': 'conn'}, {'level': 6},
    {'groups': ['zeek', 'zeek_telemetry']},
    {'groups': ['zeek', 'zeek_telemetry', 'zeek_dns_anomaly', 'zeek_operational']},
])
def test_dns_candidate_exception_does_not_promote_other_records(event, change):
    event.update(location='/opt/zeek/logs/current/' + change.get('log_type', 'dns') + '.log',
                 data={'query': 'example.test', 'qtype_name': 'TXT'})
    event['rule'] = {'id': change.get('rule_id', '100154'), 'level': change.get('level', 7),
                     'description': 'DNS candidate',
                     'groups': change.get('groups', ['zeek', 'zeek_telemetry', 'zeek_dns_anomaly'])}
    mapped = map_wazuh_alert(event)
    assert mapped['event_kind'] == 'telemetry'
    assert not ai_eligible(mapped)


def test_low_rare_dns_alert_is_visible_and_manual_only_by_default(tmp_path, event, monkeypatch):
    monkeypatch.setenv('WAZUH_AI_MIN_LEVEL', '7')
    event.update(location='/opt/zeek/logs/current/dns.log',
                 data={'query': 'example.test', 'qtype_name': 'NULL'})
    event['rule'] = {'id': '100181', 'level': 5, 'description': 'Repeated rare DNS',
                     'groups': ['zeek', 'zeek_detection', 'zeek_dns_anomaly']}
    mapped = map_wazuh_alert(event)
    assert mapped['event_kind'] == 'alert' and mapped['severity'] == 'LOW'
    assert mapped['ai_allowed'] and not ai_eligible(mapped)
    store = EventStore(tmp_path / 'runtime.db')
    stored, duplicate = store.accept(mapped, ai_eligible(mapped))
    assert not duplicate and stored['ai_status'] == 'skipped'
    assert store.retry(stored['id']) and store.queue_stats() == {'queued': 1}


@pytest.mark.parametrize('change', [
    {'id': '100180'}, {'level': 4}, {'groups': ['zeek', 'zeek_dns_anomaly']},
    {'groups': ['zeek', 'zeek_detection', 'zeek_dns_anomaly', 'zeek_operational']},
])
def test_low_dns_rare_alert_exception_does_not_promote_unrelated_events(event, change):
    event.update(location='/opt/zeek/logs/current/dns.log',
                 data={'query': 'example.test', 'qtype_name': 'NULL'})
    event['rule'] = {'id': '100181', 'level': 5, 'description': 'DNS',
                     'groups': ['zeek', 'zeek_detection', 'zeek_dns_anomaly'], **change}
    assert map_wazuh_alert(event)['event_kind'] == 'telemetry'


def test_agent_queue_alerts_remain_visible_but_skip_ai(event):
    for rule in ('202','203','204'):
        event['rule']={'id':rule,'level':8,'description':'Agent queue pressure','groups':['ossec']}
        mapped=map_wazuh_alert(event)
        assert mapped['event_kind']=='alert' and not ai_eligible(mapped)
