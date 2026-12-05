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
    question_origins, hypothesis_origins = {}, {}
    for row in rows:
        value = json.loads(row['result'])
        if row['kind'] == 'v3_plan':
            board = value
            for q in value.get('questions', []):
                question_origins.setdefault(q['id'], 0)
            for h in value.get('hypotheses', []):
                hypothesis_origins.setdefault(h['id'], 0)
        else:
            rounds.append({**value, 'started': row['started']})
            board = value.get('board') or board
            round_no = value.get('round')
            if isinstance(round_no, int) and round_no >= 0:
                for qid in value.get('added_questions', []):
                    question_origins.setdefault(qid, round_no)
                for q in (value.get('board') or {}).get('questions', []):
                    question_origins.setdefault(q['id'], round_no)
                for h in (value.get('board') or {}).get('hypotheses', []):
                    hypothesis_origins.setdefault(h['id'], round_no)
    finished = detail['status'] in {'completed', 'failed'}
    # Recover historical V3 explanations without rewriting the original audit.
    # A reused call can serve several questions: never replace its original
    # explanation with the reason from a later cache/duplicate action.
    questions = {q['id']: q for q in (board or {}).get('questions', [])}
    contexts = {}
    for record in rounds:
        for action in record.get('actions', []):
            if not action.get('call_id'):
                continue
            qid = action.get('question_id')
            context = {'question_id': qid, 'question': action.get('question') or questions.get(qid, {}).get('text'),
                       'reason': action.get('rationale'), 'round': record['round'],
                       'tool': action.get('tool'), 'executed': action.get('executed'),
                       'cache_hit': action.get('cache_hit'), 'status': action.get('status')}
            contexts.setdefault(action['call_id'], []).append(context)
    if detail.get('section') == 'activity':
        for item in detail.get('items', []):
            item['investigation_engine'] = 'adaptive_v3'
            if item['kind'] != 'tool':
                continue
            linked = [c for c in contexts.get(item['id'], []) if c['tool'] == item['name']]
            if not linked:
                continue
            item['action_contexts'] = linked
            original = next((c for c in linked if c['executed'] is not False
                             and not c['cache_hit'] and c['status'] != 'duplicate'), None)
            if original:
                explanation = dict(item.get('model_explanation') or {})
                for key, value in {'task_id': original['question_id'], 'question': original['question'],
                                   'reason': original['reason']}.items():
                    if value and (not explanation.get(key) or key == 'task_id'):
                        explanation[key] = value
                item['model_explanation'] = explanation
    tasks, hypotheses = [], []
    if board:
        status, verdicts = board.get('status', {}), board.get('hypothesis_status', {})
        hypotheses = [{'id': h['id'], 'kind': h['kind'], 'explanation': h['statement'],
                       'introduced_round': hypothesis_origins.get(h['id'])} for h in board['hypotheses']]
        for q in board['questions']:
            item = status.get(q['id'])
            state = ('completed' if item and item['status'] == 'answered' else
                     'inconclusive' if finished or (item and item['status'] == 'unanswerable') else 'in_progress')
            batches = []
            for record in rounds:
                actions = [a for a in record.get('actions', []) if a.get('question_id') == q['id']]
                if actions:
                    batches.append({'batch_id': f"v3-{record['round']}-{q['id']}", 'status': 'ok',
                                    'round': record['round'] + 1,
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
                          'assessment': assessment, 'batches': batches, 'calls': [],
                          'introduced_round': question_origins.get(q['id'])})
    cited = {ref for task in tasks for finding in (task.get('assessment') or {}).get('findings', [])
             for ref in finding.get('evidence_ids', [])}
    origins = {}
    if cited:
        with audit.connect() as db:
            records = db.execute('SELECT id,payload FROM evidence WHERE incident_id=? AND id IN ('
                                 + ','.join('?' for _ in cited) + ')', (incident, *sorted(cited))).fetchall()
        for row in records:
            evidence = json.loads(row['payload'])
            data = evidence.get('data') or {}
            rule = data.get('rule') or {}
            tool = evidence.get('tool')
            retrievals = []
            for record in rounds:
                for action in record.get('actions', []):
                    if (action.get('tool') == tool and row['id'] in action.get('evidence_ids', [])
                            and action.get('executed') is True and not action.get('cache_hit')):
                        retrievals.append({'round': record['round'] + 1, 'question_id': action.get('question_id'),
                                           'reason': action.get('rationale'), 'arguments': action.get('arguments'),
                                           'returned_count': action.get('returned_count'),
                                           'evidence_ids': action.get('evidence_ids') or [],
                                           'observations': action.get('observations') or {}})
            origins[row['id']] = {'evidence_id': row['id'], 'tool': tool,
                                  'evidence_type': evidence.get('evidence_type'),
                                  'source_product': data.get('source_product'),
                                  'rule_groups': rule.get('groups') or [], 'query': evidence.get('query'),
                                  'retrievals': retrievals}
    for task in tasks:
        refs = dict.fromkeys(ref for f in (task.get('assessment') or {}).get('findings', [])
                             for ref in f.get('evidence_ids', []))
        task['answer_evidence_sources'] = [origins[ref] for ref in refs if ref in origins]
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
