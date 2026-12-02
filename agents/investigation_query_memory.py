"""Incident-scoped query reuse. No LLM, no raw payload in the prompt."""
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

READ_OK = {'ok', 'empty', 'truncated'}
# Exactly the top-level operational fields written by EventStore/API. Never
# remove nested fields from raw_event: they are source telemetry.
OPERATIONAL_FIELDS = frozenset({
    'ai_progress', 'ai_status', 'ai_error', 'ai_allowed', 'ai_skip_reason',
    'ai_group', 'ai_manual_request', '_job_generation', '_ignored_before_reset',
    'investigation', 'investigation_report', 'playbook_proposal',
    'grounded_response', '_automatic_response_plan',
})


def source_payload(value):
    if value is None:
        return None
    payload = json.loads(value)
    if not isinstance(payload, dict):
        raise ValueError('Expected an event object')
    return {k: v for k, v in payload.items() if k not in OPERATIONAL_FIELDS}



def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def effective_arguments(tool, arguments, alert):
    """Called only AFTER original argument/scope validation. Never widen scope."""
    args = dict(arguments)
    if tool == 'search_rootkit_evidence':
        from agents.rootkit_evidence import extract_pid
        # Explicit PID is retained. Only omitted PID resolves to the trigger default.
        if args.get('pid') is None:
            args['pid'] = extract_pid(alert)
        # Rootkit IP is scope checked but is not used as a result filter.
        args['ip'] = None
    return args


def scoped_revision(path, agent, since, until, *, rootkit=False, max_rows=4096, seconds=.4):
    """Conservative, bounded snapshot of retained inputs, including late arrivals.

    None means freshness could not be proven. Caller must fall back to a more
    conservative revision or decline reuse, never treat None as a stable key.
    The hash covers indexed fields, payloads, log metadata and auth facts.
    """
    deadline = time.monotonic() + seconds
    db = None
    try:
        end = until
        extra = ''
        if rootkit:
            from agents.rootkit_evidence import LATE_ARRIVAL_HOURS, PRODUCER
            end = (datetime.fromisoformat(until.replace('Z', '+00:00')) +
                   timedelta(hours=LATE_ARRIVAL_HOURS)).isoformat().replace('+00:00', 'Z')
            extra = """ AND i.category != 'network' AND (
                json_extract(COALESCE(e.payload,z.payload),'$.raw_event.data.producer')=? OR
                CAST(json_extract(COALESCE(e.payload,z.payload),'$.rule.id') AS TEXT)
                    IN ('521','5132','100200','100201','100205','100206'))"""
        params = [agent, since, end] + ([PRODUCER] if rootkit else []) + [max_rows + 1]
        db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=.1)
        db.execute('PRAGMA query_only=ON')
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        sql = """SELECT i.*, l.origin,l.log_type,l.kind,a.outcome,a.attempt_outcome,
                       COALESCE(e.payload,z.payload)
                 FROM investigation_event_index i
                 LEFT JOIN events e ON e.id=i.id
                 LEFT JOIN zeek_logs z ON z.id=i.id
                 LEFT JOIN log_index l ON l.id=i.id
                 LEFT JOIN authentication_facts a ON a.id=i.id
                 WHERE i.agent_id=? AND i.event_time>=? AND i.event_time<=?""" + extra + " ORDER BY i.event_time,i.id LIMIT ?"
        h = hashlib.sha256()
        total_bytes = 0
        for count, row in enumerate(db.execute(sql, params), 1):
            data = encoded([*row[:-1], source_payload(row[-1])]).encode('utf-8')
            total_bytes += len(data)
            if count > max_rows or total_bytes > 16*1024*1024 or time.monotonic() > deadline:
                return None
            h.update(len(data).to_bytes(8, 'big'))
            h.update(data)
        return ['scoped-v2', h.hexdigest()]
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return None
    finally:
        if db is not None:
            db.close()


def knowledge_revision(path, collection, embedding, max_files=256):
    """Conservative stamp for the local persistent Chroma corpus; fail closed."""
    root = Path(path).resolve()
    if not (root / 'chroma.sqlite3').is_file():
        return None
    stamps = []
    deadline = time.monotonic() + .2
    try:
        for entry in root.rglob('*'):
            if time.monotonic() > deadline or len(stamps) >= max_files:
                return None
            if entry.is_symlink():
                return None
            if entry.is_file() and not entry.name.endswith('-shm'):
                st = entry.stat()
                stamps.append((entry.relative_to(root).as_posix(), st.st_dev, st.st_ino,
                               st.st_size, st.st_mtime_ns))
        return ['knowledge-v1', str(root), collection, embedding, sorted(stamps)]
    except OSError:
        return None


def query_identity(action):
    return encoded([action.get('tool'), action.get('arguments')])


def recent_queries(audit, incident_id, task, scope, max_bytes=530):
    """Bounded incident-wide history, across tasks and plan versions."""
    with audit.connect() as db:
        rows = db.execute("""SELECT result FROM calls WHERE incident_id=?
            AND kind='task_batch' AND state='completed'
            ORDER BY started DESC,id DESC LIMIT 40""", (incident_id,)).fetchall()
    candidates, seen = [], set()
    for row in rows:
        batch = json.loads(row[0])
        for action in batch.get('actions', []):
            if action.get('arguments') is None:
                continue
            key = query_identity(action)
            if key in seen:
                continue
            seen.add(key)
            args = {k:v for k,v in action['arguments'].items() if v is not None and
                    not (k in ('agent_id','since','until') and v == scope.get(k))}
            item = {'tool': action['tool'], 'args': args, 'status': action['status'],
                    'count': action.get('returned_count', 0), 'task': batch.get('task_id')}
            if action.get('status') in READ_OK:
                item['checked'] = True
                actual = action['arguments']
                if all(actual.get(k) == scope.get(k) for k in ('agent_id','since','until')):
                    item['full_scope'] = True
                if action.get('status') == 'truncated' or action.get('observations', {}).get('truncated'):
                    item['partial'] = True
            result_id = (action.get('observations') or {}).get('aggregate_evidence_id')
            if result_id:
                item['result_id'] = result_id  # where this query's summarized result is
            if action.get('cache_hit'):
                item['reused'] = True
            if action.get('error'):
                item['error'] = str(action['error'])[:80]
            candidates.append(item)
    # Reserve representation for prior tasks without hiding the active task history.
    current = [a for a in candidates if a['task'] == task['id']]
    other = [a for a in candidates if a['task'] != task['id']]
    ordered = (current[:1] + other[:1] + current[1:] + other[1:])
    result = []
    for item in ordered:
        if len(encoded(result + [item]).encode('utf-8')) <= max_bytes:
            result.append(item)
    return result


def batch_has_gain(batch, earlier):
    """Do not equate a different argument string with information gain.

    New factual/guidance references or a first observed empty coverage query
    may be valuable. A changed aggregate/coverage observation is also useful.
    Reusing prior evidence for a *new task* can warrant one assessment round.
    This function is task-relative: cross-task reuse remains available.
    """
    previous = [a for b in earlier for a in b.get('actions', []) if a.get('status') in READ_OK]
    current = [a for a in batch.get('actions', []) if a.get('status') in READ_OK]
    prior_refs = {r for a in previous for k in ('evidence_ids','guidance_ids') for r in a.get(k, [])}
    prior_keys = {query_identity(a) for a in previous}
    prior_results = {encoded([a.get('tool'), a.get('status'), sorted(a.get('evidence_ids', [])),
                              sorted(a.get('guidance_ids', [])), a.get('observations', {})]) for a in previous}
    for a in current:
        refs = set(a.get('evidence_ids', [])) | set(a.get('guidance_ids', []))
        if refs - prior_refs:
            return True
        signature = encoded([a.get('tool'), a.get('status'), sorted(a.get('evidence_ids', [])),
                             sorted(a.get('guidance_ids', [])), a.get('observations', {})])
        # A cache hit replays a stored result; its observations can be shaped
        # differently from the executed copy without carrying new information.
        if signature not in prior_results and a.get('observations') and not a.get('cache_hit'):
            return True
        if a.get('status') == 'empty' and query_identity(a) not in prior_keys:
            return True
    return not earlier and bool(current)


def incident_batches(audit, incident_id):
    """All durable batches in this incident; no data from other incidents."""
    with audit.connect() as db:
        rows = db.execute("""SELECT result FROM calls WHERE incident_id=?
            AND kind='task_batch' AND state='completed'
            ORDER BY started,id""", (incident_id,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def review_gain(batch, earlier, visible_refs=()):
    """Global gain + one chance to inspect previously unseen factual evidence.

    Cache hits are usable, but do not independently corroborate an incident.
    Guidance is not a fact. An unseen fact can justify the next assessment, even
    if another task collected it earlier. The caller limits task-relative retries.
    """
    if batch_has_gain(batch, earlier):
        return True
    visible = set(visible_refs)
    # When a replayed query's summary was already shown, its remaining raw lines
    # add nothing the assessment has not seen in summarized form; another round
    # would pack the same items again.
    refs = {r for a in batch.get('actions', []) if a.get('status') in READ_OK
            and not (a.get('cache_hit') and (a.get('observations') or {}).get('aggregate_evidence_id') in visible)
            for r in a.get('evidence_ids', [])}
    return bool(refs - visible)


def checked_tools(memory):
    return {item['tool'] for item in memory if item.get('checked') and item.get('full_scope') and not item.get('partial')}


def validate_temporal_arguments(tool, args, since, until):
    """Reject impossible scoped aggregates before consuming a physical tool slot."""
    if tool not in {'summarize_dns_activity', 'compare_dns_baseline', 'summarize_zeek_flows'}:
        return
    def stamp(v):
        parsed = datetime.fromisoformat(v.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError('Timestamp must contain timezone')
        return parsed
    lo, hi = stamp(since), stamp(until)
    start, end = stamp(args['since']), stamp(args['until'])
    if not lo <= start < end <= hi:
        raise ValueError('Interval outside incident scope')
    if tool == 'compare_dns_baseline':
        b0, b1 = stamp(args['baseline_since']), stamp(args['baseline_until'])
        if not lo <= b0 < b1 <= start or b1-b0 != end-start:
            raise ValueError('Baseline must be equal, earlier, non-overlapping and inside incident scope')
