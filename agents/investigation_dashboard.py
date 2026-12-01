"""Bounded, read-only V2 dossier projection for the existing dashboard API.
No raw model messages, full logs, claim tokens or internal cache keys are exposed.
"""
import json


def _pick(value, keys):
    return {k: value[k] for k in keys if k in value}


def add_adaptive_detail(audit, detail):
    if detail['summary'].get('investigation_engine') != 'adaptive_v2':
        return detail
    incident = detail['id']
    with audit.connect() as db:
        plans = db.execute('SELECT version,draft,triage FROM investigation_plans WHERE incident_id=? ORDER BY version DESC LIMIT 3', (incident,)).fetchall()
        states = db.execute('SELECT plan_version,task_id,status,reason,attempts FROM investigation_tasks WHERE incident_id=? ORDER BY plan_version,task_id', (incident,)).fetchall()
        rows = db.execute("""SELECT id,kind,name,state,args,result FROM calls WHERE incident_id=?
            AND kind IN ('task_batch','findings_assessment','review_gate','plan_patch','replan_attempt')
            ORDER BY started DESC,id DESC LIMIT 100""", (incident,)).fetchall()
    latest = plans[0] if plans else None
    latest_version = latest['version'] if latest else None
    assessment_by_task, explanations, selections, metadata, patches, resolutions = {}, {}, {}, {}, [], {}
    for row in rows:
        v = json.loads(row['result']) if row['result'] else {}
        m = json.loads(row['args'])
        kind = row['kind']
        item = _pick(m, ('task_id','plan_version'))
        if kind == 'task_batch' and row['state'] == 'completed':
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
                assessment_by_task.setdefault(v['task_id'], _pick(v, ('findings','hypotheses','open_questions','proposed_outcome','outcome_reason')))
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
    # Preserve earlier plan versions as compact history; detailed current tasks only.
    current_tasks, hypotheses = [], []
    if latest:
        draft, triage = json.loads(latest['draft']), json.loads(latest['triage'])
        state = {r['task_id']: dict(r) for r in states if r['plan_version'] == latest_version}
        for t in draft['tasks']:
            current_tasks.append({**_pick(t, ('id','objective','question','gap','hypotheses','candidate_sources','completion_criteria','dependencies','priority')),
                **_pick(state.get(t['id'], {}), ('status','reason','attempts')),
                'assessment': assessment_by_task.get(t['id']), 'replacement_task_id': resolutions.get(t['id'])})
        hypotheses = triage.get('hypotheses', [])
    detail['adaptive'] = {'engine':'adaptive_v2','plan_version':latest_version,
        'objective':json.loads(latest['draft'])['objective'] if latest else None,
        'tasks':current_tasks,'hypotheses':hypotheses,'patches':patches[:3],
        'performance':detail['summary'].get('performance') or (detail.get('report') or {}).get('performance') or {}}
    for item in detail['items']:
        if item['id'] in metadata:
            item['adaptive'] = metadata[item['id']]
        if item['kind'] == 'tool' and item['id'] in explanations:
            item['model_explanation'] = explanations[item['id']]
        if item['kind'] == 'model' and item['id'] in selections:
            item['selected_tools'] = selections[item['id']]
    return detail
