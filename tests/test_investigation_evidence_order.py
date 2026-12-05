"""Evidence display follows completed tool returns, not source event timestamps."""
from agents.investigation_store import InvestigationStore


def test_tool_completion_order_is_paginated_deduplicated_and_incident_scoped(tmp_path):
    audit = InvestigationStore(tmp_path / 'audit.sqlite3')
    incident = audit.create('alert', {})['id']
    other = audit.create('other', {})['id']

    def evidence(name, stamp, tool='slow', run=None, kind='observed'):
        return audit.add_evidence(run or incident, name, kind,
                                  {'event_time': stamp, 'full_log': name}, tool, {})

    def returned(name, refs, finish, start, aggregate=None):
        result = {'status': 'ok', 'items': [{'evidence_id': ref} for ref in refs]}
        if aggregate:
            result['aggregate_evidence_id'] = aggregate
        audit.call(incident, name, 'tool', name, {}, None, lambda: result)
        with audit.connect() as db:
            db.execute('UPDATE calls SET started=?,finished=? WHERE incident_id=? AND id=?',
                       (start, finish, incident, name))

    trigger = evidence('trigger', '2026-12-05T10:00:00Z', 'get_alert', kind='trigger')
    slow = evidence('slow', '2026-12-01T00:00:00Z')
    shared = evidence('shared', '2026-12-02T00:00:00Z')
    fast_a = evidence('fast-a', '2026-11-01T00:00:00Z', 'fast')
    fast_b = evidence('fast-b', '2026-11-02T00:00:00Z', 'fast')
    aggregate = evidence('aggregate', '2026-12-04T00:00:00Z', 'fast', kind='aggregate')
    orphan = evidence('unreturned', '2020-01-01T00:00:00Z')
    foreign = evidence('foreign', '2010-01-01T00:00:00Z', run=other)
    returned('get_alert', [trigger], finish=1, start=0)
    # Slow began and collected records first, but fast completed first.
    returned('slow', [shared, slow], finish=20, start=2)
    returned('fast', [fast_b, fast_a, shared, foreign], finish=10, start=5, aggregate=aggregate)
    returned('reuse', [fast_b, fast_a, shared], finish=30, start=25)
    expected = [trigger, fast_b, fast_a, shared, aggregate, slow, orphan]
    actual = []
    offset = 0
    revision = None
    while True:
        page = audit.detail(incident, 'evidence', limit=2, offset=offset)
        assert page['evidence_order'] == 'tool_return'
        assert page['total'] == len(expected)
        revision = revision or page['evidence_order_revision']
        assert page['evidence_order_revision'] == revision
        actual.extend(e['evidence_id'] for e in page['items'])
        if page['next_offset'] is None:
            break
        offset = page['next_offset']
    assert actual == expected
    assert foreign not in actual and len(actual) == len(set(actual))
    # Presentation order neither rewrites provenance nor changes workflow chronology.
    assert next(e for e in audit.evidence(incident) if e['evidence_id'] == shared)['tool'] == 'slow'
    assert audit.evidence(incident)[0]['evidence_id'] == orphan
    late = evidence('late-old-log', '2000-01-01T00:00:00Z', 'late')
    returned('late', [late], finish=40, start=35)
    page = audit.detail(incident, 'evidence', limit=100)
    assert [e['evidence_id'] for e in page['items']] == expected[:-1] + [late, orphan]
    assert page['evidence_order_revision'] != revision


def test_guidance_return_order_and_revision_change_without_new_evidence(tmp_path):
    audit = InvestigationStore(tmp_path / 'audit.sqlite3')
    incident = audit.create('alert', {})['id']
    first = audit.add_evidence(incident, 'first', 'observed', {}, 'first', {})
    second = audit.add_evidence(incident, 'second', 'guidance', {}, 'search_knowledge', {})
    before = audit.detail(incident, 'evidence')
    assert [e['evidence_id'] for e in before['items']] == [first, second]
    audit.call(incident, 'knowledge', 'tool', 'search_knowledge', {}, None,
               lambda: {'status': 'ok', 'items': [{'guidance_id': second}]})
    after = audit.detail(incident, 'evidence')
    assert after['total'] == before['total']
    assert after['evidence_order_revision'] != before['evidence_order_revision']
    assert [e['evidence_id'] for e in after['items']] == [second, first]
