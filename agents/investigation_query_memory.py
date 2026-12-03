"""Incident-scoped query reuse for the tool executor. No LLM, no raw payload in the prompt."""
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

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
