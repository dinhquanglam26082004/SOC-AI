"""Bounded, read-only V3 dossier projection for the existing dashboard API.
No raw model messages, full logs or internal cache keys are exposed.
"""
import json


ACTION_KEYS = ('action_id', 'tool', 'hypothesis_ids', 'question', 'rationale', 'arguments', 'status', 'error',
               'evidence_ids', 'guidance_ids', 'returned_count', 'observations', 'call_id', 'cache_hit',
               'executed', 'query_seconds', 'cache_basis')


def add_loop_detail(audit, detail):
    """V3 projection in the shape the dashboard already renders: each question is a task."""
    incident = detail['id']
    with audit.connect() as db:
        rows = db.execute("""SELECT kind,result,started FROM calls WHERE incident_id=? AND state='completed'
            AND kind IN ('v3_plan','v3_round') ORDER BY started,id""", (incident,)).fetchall()
        stages = db.execute("""SELECT node AS name,state,started,finished FROM workflow_steps
            WHERE incident_id=? ORDER BY started,id LIMIT 201""", (incident,)).fetchall()
    board, rounds = None, []
    for row in rows:
        value = json.loads(row['result'])
        if row['kind'] == 'v3_plan':
            board = value
        else:
            rounds.append({**value, 'started': row['started']})
            board = value.get('board') or board
    finished = detail['status'] in {'completed', 'failed'}
    tasks, hypotheses = [], []
    if board:
        status, verdicts = board.get('status', {}), board.get('hypothesis_status', {})
        hypotheses = [{'id': h['id'], 'kind': h['kind'], 'explanation': h['statement']} for h in board['hypotheses']]
        for q in board['questions']:
            item = status.get(q['id'])
            state = ('completed' if item and item['status'] == 'answered' else
                     'inconclusive' if finished or (item and item['status'] == 'unanswerable') else 'in_progress')
            batches = []
            for record in rounds:
                actions = [a for a in record.get('actions', []) if a.get('question_id') == q['id']]
                if actions:
                    batches.append({'batch_id': f"v3-{record['round']}-{q['id']}", 'status': 'ok',
                                    'started': record['started'], 'reason': record.get('reason') or (
                                        'Vòng đánh giá ' + str(record['round'])),
                                    'actions': [{k: a[k] for k in ACTION_KEYS if k in a} for a in actions]})
            assessment = None
            if item or any(h in verdicts for h in q['hypotheses']):
                assessment = {
                    'findings': [{'statement': item['answer'], 'evidence_ids': item['evidence_ids']}]
                                if item and item['status'] == 'answered' else [],
                    'hypotheses': [{'hypothesis_id': h, 'status': verdicts[h]['status'], 'rationale': verdicts[h]['rationale']}
                                   for h in q['hypotheses'] if h in verdicts],
                    'open_questions': [],
                    'outcome_reason': item['answer'] if item and item['status'] != 'answered' else None}
            tasks.append({'id': q['id'], 'objective': q['text'], 'question': q['text'], 'hypotheses': q['hypotheses'],
                          'status': state, 'reason': None if not item or item['status'] == 'answered'
                          else 'unanswerable_with_sources' if item['status'] == 'unanswerable' else None,
                          'assessment': assessment, 'batches': batches, 'calls': []})
    detail['adaptive'] = {'engine': 'adaptive_v3', 'plan_version': 1 if board else None,
        'objective': 'Điều tra: ' + str(detail['summary'].get('trigger_title') or 'cảnh báo bảo mật'),
        'tasks': tasks, 'hypotheses': hypotheses, 'patches': [], 'history': [],
        'stages': [dict(r) for r in stages[:200]], 'model_stages': [], 'projection_truncated': False,
        'stop_reason': (detail.get('report') or {}).get('stop_reason') or detail['summary'].get('stop_reason'),
        'performance': detail['summary'].get('performance') or (detail.get('report') or {}).get('performance') or {}}
    return detail


def add_adaptive_detail(audit, detail):
    if detail['summary'].get('investigation_engine') == 'adaptive_v3':
        return add_loop_detail(audit, detail)
    return detail
