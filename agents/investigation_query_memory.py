"""Bounded, read-only telemetry revision for incident-scoped query reuse."""
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

OPERATIONAL_FIELDS = frozenset({
    'ai_progress', 'ai_status', 'ai_error', 'ai_allowed', 'ai_skip_reason',
    'ai_group', 'ai_manual_request', '_job_generation', '_ignored_before_reset',
    'investigation', 'investigation_report', 'playbook_proposal',
    'grounded_response', '_automatic_response_plan',
})


def effective_arguments(tool, arguments, alert):
    args = dict(arguments)
    if tool == 'search_rootkit_evidence':
        from agents.rootkit_evidence import extract_pid
        if args.get('pid') is None:
            args['pid'] = extract_pid(alert)
        # The existing tool validates IP scope but does not filter on IP.
        args['ip'] = None
    return args


def scoped_revision(path, agent, since, until, *, rootkit=False, max_rows=4096, seconds=.4):
    """Return None when freshness cannot be established within the IO budget."""
    deadline = time.monotonic() + seconds
    db = None
    try:
        if rootkit:
            from agents.rootkit_evidence import LATE_ARRIVAL_HOURS
            until = (datetime.fromisoformat(until.replace('Z', '+00:00')) +
                     timedelta(hours=LATE_ARRIVAL_HOURS)).isoformat().replace('+00:00', 'Z')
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
                 WHERE i.agent_id=? AND i.event_time>=? AND i.event_time<=?
                 ORDER BY i.event_time,i.id LIMIT ?"""
        h = hashlib.sha256()
        total_bytes = 0
        for count, row in enumerate(db.execute(sql, (agent, since, until, max_rows+1)), 1):
            payload = json.loads(row[-1]) if row[-1] is not None else None
            if payload is not None:
                if not isinstance(payload, dict):
                    return None
                payload = {k:v for k,v in payload.items() if k not in OPERATIONAL_FIELDS}
            data = json.dumps([*row[:-1], payload], ensure_ascii=False, sort_keys=True,
                              separators=(',', ':')).encode('utf-8')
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
