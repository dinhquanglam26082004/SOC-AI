"""Bounded, read-only V2 dossier projection for the existing dashboard API.
No raw model messages, full logs, claim tokens or internal cache keys are exposed.
"""
import json
from collections import defaultdict


def _pick(value, keys):
    return {k: value[k] for k in keys if k in value}


def _add_v2_history(audit, detail):
    if detail['summary'].get('investigation_engine') != 'adaptive_v2':
        return detail
    incident = detail['id']
    with audit.connect() as db:
        plans = db.execute('SELECT version,draft,triage FROM investigation_plans WHERE incident_id=? ORDER BY version DESC LIMIT 3', (incident,)).fetchall()
        states = db.execute('SELECT plan_version,task_id,status,reason,attempts FROM investigation_tasks WHERE incident_id=? ORDER BY plan_version,task_id', (incident,)).fetchall()
        rows = db.execute("""SELECT id,kind,name,state,args,result,started,finished FROM calls WHERE incident_id=?
            AND kind IN ('task_batch','findings_assessment','investigation_decision','review_gate','plan_patch','replan_attempt')
            ORDER BY started DESC,id DESC LIMIT 201""", (incident,)).fetchall()
        call_rows = db.execute("""SELECT id,kind,name,state,args,result,started,finished FROM calls
            WHERE incident_id=? AND kind IN ('model','tool')
            ORDER BY started DESC,id DESC LIMIT 201""", (incident,)).fetchall()
        stages = db.execute("""SELECT node AS name,state,started,finished FROM workflow_steps
            WHERE incident_id=? ORDER BY started,id LIMIT 201""", (incident,)).fetchall()
    latest = plans[0] if plans else None
    latest_version = latest['version'] if latest else None
    assessment_by_task, explanations, selections, metadata, patches, resolutions = {}, {}, {}, {}, [], {}
    batches, task_calls = defaultdict(list), defaultdict(list)
    model_calls = []
    # Model/tool audit can precede the durable batch; keep only explicitly linked IDs.
    for row in reversed(call_rows[:200]):
        args = json.loads(row['args'])
        result = json.loads(row['result']) if row['result'] else {}
        info = {**_pick(dict(row), ('id','kind','name','state','started','finished')),
                **_pick(args, ('task_id','plan_version','batch_id','action_id','hypothesis_ids'))}
        if row['kind'] == 'model':
            info['error'] = result.get('detail') if row['state'] == 'error' else None
            model_calls.append(info)
        else:
            info.update(arguments=args.get('arguments', {}), outcome=result.get('status'),
                        returned_count=len(result.get('items', [])), total_matched=result.get('total_matched'),
                        error=result.get('error'))
        if info.get('task_id') and info.get('plan_version') is not None:
            task_calls[(info['plan_version'], info['task_id'])].append(info)
    for row in rows[:200]:
        v = json.loads(row['result']) if row['result'] else {}
        m = json.loads(row['args'])
        kind = row['kind']
        item = _pick(m, ('task_id','plan_version'))
        if kind == 'task_batch' and row['state'] == 'completed':
            key = (v.get('plan_version', m.get('plan_version')), v.get('task_id', m.get('task_id')))
            batch = {**_pick(v, ('batch_id','stage','model_call_id','status','error','reason','decision_reused','metrics')),
                     'batch_id': v.get('batch_id', row['id']), 'started': row['started'], 'finished': row['finished'],
                     'actions': [_pick(a, ('action_id','task_id','tool','hypothesis_ids','question','rationale',
                         'arguments','status','error','evidence_ids','guidance_ids','returned_count','observations',
                         'call_id','cache_hit','executed','query_seconds')) for a in v.get('actions', [])]}
            batches[key].append(batch)
            accepted = v.get('assessment') if v.get('stage')=='assessment' and not v.get('error') else None
            if accepted:
                batch['result_analysis'] = accepted.get('result_analysis', [])
            for a in v.get('actions', []):
                call = a.get('call_id')
                if call and not a.get('cache_hit'):
                    explanations.setdefault(call, {'question': a.get('question'), 'reason': a.get('rationale'), 'task_id': a.get('task_id')})
            model = v.get('model_call_id')
            if model:
                selections.setdefault(model, [{'name': a['tool']} for a in v.get('actions', [])])
            item.update(_pick(v, ('status','error','reason','metrics')))
        elif kind == 'findings_assessment' and row['state'] == 'completed':
            if v.get('plan_version') == latest_version:
                current = assessment_by_task.setdefault(v['task_id'], {})
                # Fold partial page updates instead of displaying only the last
                # (possibly empty) page as the entire accepted investigation.
                for field, key in (('findings','statement'),('hypotheses','hypothesis_id'),('mitre_assessments','technique_id')):
                    existing = {x[key] for x in current.get(field, [])}
                    current.setdefault(field, []).extend(x for x in v.get(field, []) if x[key] not in existing)
                for field in ('open_questions','resolved_questions','result_analysis','proposed_outcome','outcome_reason'):
                    if field in v:
                        current.setdefault(field, v[field])
            item.update(_pick(v, ('proposed_outcome','outcome_reason')))
        elif kind == 'investigation_decision' and row['state'] == 'completed':
            if v.get('plan_version') == latest_version:
                current = assessment_by_task.setdefault(v['task_id'], {})
                for field in ('proposed_outcome','outcome_reason'):
                    current.setdefault(field, v.get(field))
            item.update(_pick(v, ('proposed_outcome','outcome_reason')))
        elif kind == 'review_gate':
            item.update(_pick(v, ('route','reason','detail')))
        elif kind == 'plan_patch' and row['state'] == 'completed':
            patch = v.get('patch') or {}
            entry = {'version': v.get('plan_version'), 'reason': patch.get('reason'),
                     'added': [t['id'] for t in patch.get('add', [])], 'updated': [t['id'] for t in patch.get('update', [])],
                     'removed': patch.get('remove', []), 'resolves': patch.get('resolves', [])}
            patches.append(entry)
            for link in entry['resolves']:
                resolutions.setdefault(link['task_id'], link['replacement_task_id'])
            item.update(entry)
        elif kind == 'replan_attempt':
            item.update(_pick(v, ('status','error')))
        metadata[row['id']] = item
    # Detailed current tasks and bounded earlier batch history, linked by plan version.
    current_tasks, hypotheses = [], []
    if latest:
        draft, triage = json.loads(latest['draft']), json.loads(latest['triage'])
        state = {r['task_id']: dict(r) for r in states if r['plan_version'] == latest_version}
        for t in draft['tasks']:
            current_tasks.append({**_pick(t, ('id','objective','question','gap','hypotheses','candidate_sources','completion_criteria','dependencies','priority')),
                **_pick(state.get(t['id'], {}), ('status','reason','attempts')),
                'assessment': assessment_by_task.get(t['id']), 'replacement_task_id': resolutions.get(t['id']),
                'batches': list(reversed(batches.get((latest_version, t['id']), []))),
                'calls': task_calls.get((latest_version, t['id']), [])})
        hypotheses = triage.get('hypotheses', [])
    detail['adaptive'] = {'engine':'adaptive_v2','plan_version':latest_version,
        'objective':json.loads(latest['draft'])['objective'] if latest else None,
        'tasks':current_tasks,'hypotheses':hypotheses,'patches':patches[:3],
        'stages':[dict(r) for r in stages[:200]],
        'model_stages':[c for c in model_calls if not c.get('task_id')],
        'history':[{'plan_version':version,'task_id':task_id,'batches':list(reversed(items))}
                   for (version,task_id),items in batches.items() if version != latest_version],
        'projection_truncated': len(rows)>200 or len(call_rows)>200 or len(stages)>200,
        'stop_reason':(detail.get('report') or {}).get('stop_reason') or detail['summary'].get('stop_reason'),
        'performance':detail['summary'].get('performance') or (detail.get('report') or {}).get('performance') or {}}
    for item in detail['items']:
        if item['id'] in metadata:
            item['adaptive'] = metadata[item['id']]
        if item['kind'] == 'tool' and item['id'] in explanations:
            item['model_explanation'] = explanations[item['id']]
        if item['kind'] == 'model' and item['id'] in selections:
            item['selected_tools'] = selections[item['id']]
    return detail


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
    return _add_v2_history(audit, detail)
