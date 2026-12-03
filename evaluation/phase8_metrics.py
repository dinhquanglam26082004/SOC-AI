"""Engine-neutral metrics; never equate valid references with semantic correctness."""
import json
import math
from collections import Counter, defaultdict
from statistics import mean, median

FACTUAL = {'trigger', 'observed', 'aggregate'}
VERDICTS = {'malicious', 'benign', 'inconclusive'}


def audit_metrics(audit, incident_id):
    with audit.connect() as db:
        calls = [dict(r) for r in db.execute('SELECT * FROM calls WHERE incident_id=? ORDER BY started,id', (incident_id,))]
        stages = [dict(r) for r in db.execute('SELECT node,state,started,finished FROM workflow_steps WHERE incident_id=?', (incident_id,))]
        plans = [dict(r) for r in db.execute('SELECT version,draft FROM investigation_plans WHERE incident_id=? ORDER BY version', (incident_id,))]
        tasks = [dict(r) for r in db.execute('SELECT plan_version,task_id,status,attempts FROM investigation_tasks WHERE incident_id=?', (incident_id,))]
    counts = Counter(r['kind'] for r in calls)
    model = [r for r in calls if r['kind'] == 'model']
    tools = [r for r in calls if r['kind'] == 'tool']
    def data(r):
        return json.loads(r['result']) if r['result'] else {}
    def duration(rows):
        values = [max(0, r['finished']-r['started']) for r in rows if r['finished'] is not None]
        return round(sum(values), 3), len(values)
    def field_sum(name, divisor=1):
        values = [data(r).get(name) for r in model]
        values = [v for v in values if type(v) in (int, float) and math.isfinite(v) and v >= 0]
        return (round(sum(values)/divisor, 3) if values else None, len(values))
    stage_totals = defaultdict(float)
    for row in stages:
        if row['finished'] is not None:
            stage_totals[row['node']] += max(0, row['finished']-row['started'])
    model_seconds, model_timed = duration(model)
    tool_seconds, tool_timed = duration(tools)
    # V3 journals each loop round with the actions it ran; older dossiers used task batches.
    batches = [data(r) for r in calls if r['kind'] in ('task_batch','v3_round') and r['state']=='completed']
    action_errors = Counter(a.get('error') for b in batches for a in b.get('actions',[]) if a.get('error'))
    tool_errors = Counter(data(r).get('error') for r in tools if data(r).get('error'))
    # Pre-dispatch denials are present in round records, not necessarily in tool audit rows.
    denials = {'tool_not_allowed','invalid_scope_or_arguments','invalid_task_decision'}
    batch_denials = sum(n for k,n in action_errors.items() if k in denials)
    tool_denials = sum(n for k,n in tool_errors.items() if k in denials)
    # Some denials can appear in both layers; keep counts separate.
    cache_hits = sum(b.get('metrics',{}).get('cache_hits',sum(1 for a in b.get('actions',[]) if a.get('cache_hit')))
                     for b in batches)
    latest_version = plans[-1]['version'] if plans else None
    latest = [r for r in tasks if r['plan_version']==latest_version]
    metrics = {'model_calls':counts['model'],'tool_calls':counts['tool'],
        'model_seconds_sum':model_seconds,'model_timed_samples':model_timed,
        'tool_seconds_sum':tool_seconds,'tool_timed_samples':tool_timed,
        'model_failed_or_interrupted':sum(r['state']!='completed' for r in model),
        'tool_failed_or_interrupted':sum(r['state']!='completed' for r in tools),
        'model_names':dict(Counter(r['name'] for r in model)),
        'tool_names':dict(Counter(r['name'] for r in tools)),
        'tool_statuses':dict(Counter(data(r).get('status') or r['state'] for r in tools)),
        'tool_audit_errors':dict(tool_errors),'batch_action_errors':dict(action_errors),
        'tool_audit_denials':tool_denials,'batch_action_denials':batch_denials if batches else None,
        'node_seconds':{k:round(v,3) for k,v in stage_totals.items()},
        'unfinished_stage_count':sum(r['finished'] is None for r in stages),
        'plan_versions':len(plans),'initial_task_count':len(json.loads(plans[0]['draft'])['tasks']) if plans else None,
        'latest_task_count':len(latest) if plans else None,
        'latest_task_statuses':dict(Counter(r['status'] for r in latest)) if plans else None,
        'replan_attempts':counts['replan_attempt'],'accepted_replans':max(0,len(plans)-1),'batches':len(batches),
        'cache_hits':cache_hits if batches else None,
        'batch_requested_actions':sum(b.get('metrics',{}).get('requested',len(b.get('actions',[]))) for b in batches) if batches else None,
        'task_selection_reused_batches':sum(bool(b.get('decision_reused')) for b in batches) if batches else None}
    for source, target, divisor in [('prompt_eval_count','prompt_tokens',1),('eval_count','output_tokens',1),
            ('load_duration','model_load_seconds',1e9),('prompt_eval_duration','prompt_eval_seconds',1e9),
            ('eval_duration','output_eval_seconds',1e9)]:
        metrics[target],metrics[target+'_samples']=field_sum(source,divisor)
    n=metrics['batch_requested_actions']
    metrics['cache_hit_rate_per_requested_action']=round(cache_hits/n,4) if n else None
    return metrics


def quality_metrics(report, evidence, expected, required_record_ids=()):
    factual = {e['evidence_id']:e for e in evidence if e.get('evidence_type') in FACTUAL}
    by_id = {e['evidence_id']:e for e in evidence}
    report = report or {}
    findings=report.get('findings') or []
    refs=[]
    for f in findings:
        refs.extend(f.get('evidence_ids') or [])
    for h in report.get('hypotheses') or []:
        for key in ('evidence_ids','supporting','refuting'):
            refs.extend(h.get(key) or [])
    cited=set(refs)
    collected={e.get('source_record_id') for e in factual.values()}
    cited_records={factual[r].get('source_record_id') for r in cited & factual.keys()}
    required=set(required_record_ids)
    verdict=report.get('verdict')
    return {'verdict':verdict,'model_verdict':report.get('model_verdict'),
        'expected_verdict':expected,'verdict_match':verdict==expected if expected in VERDICTS and verdict in VERDICTS else None,
        'model_verdict_match':report.get('model_verdict')==expected if expected in VERDICTS and report.get('model_verdict') in VERDICTS else None,
        'needs_analyst':report.get('needs_analyst'),'fallback':report.get('generated_by')=='workflow_budget_stop',
        'finding_count':len(findings),'findings_without_references':sum(not f.get('evidence_ids') for f in findings),
        'evidence_counts':dict(Counter(e.get('evidence_type') for e in evidence)),
        'cited_factual_ids':len(cited & factual.keys()),'unknown_reference_count':len(cited-by_id.keys()),
        'nonfactual_reference_count':len((cited & by_id.keys())-factual.keys()),
        'references_valid':not (cited-factual.keys()) and all(f.get('evidence_ids') for f in findings),
        'required_record_count':len(required) if required else None,
        'required_records_collected':len(required & collected) if required else None,
        'required_records_cited':len(required & cited_records) if required else None,
        'required_record_collection_rate':len(required & collected)/len(required) if required else None,
        'required_record_citation_rate':len(required & cited_records)/len(required) if required else None,
        'stop_reason':report.get('stop_reason')}


def distribution(values):
    values=sorted(v for v in values if type(v) in (int,float) and math.isfinite(v))
    if not values:
        return {'n':0,'mean':None,'median':None,'p95':None,'min':None,'max':None}
    # Report nearest-rank p95 only when there are at least 20 samples.
    return {'n':len(values),'mean':round(mean(values),3),'median':round(median(values),3),
            'p95':round(values[math.ceil(.95*len(values))-1],3) if len(values)>=20 else None,
            'min':round(values[0],3),'max':round(values[-1],3)}


def summarize_group(rows):
    completed=[r for r in rows if r['workflow_completed']]
    substantive=[r for r in completed if not r['quality']['fallback']]
    labeled=[r for r in completed if r['quality']['verdict_match'] is not None]
    labels=[r for r in rows if r['quality']['expected_verdict'] in VERDICTS]
    correct=sum(r['quality']['verdict_match'] is True for r in labeled)
    return {'runs':len(rows),'workflow_completed':len(completed),'nonfallback_reports':len(substantive),
            'failed':len(rows)-len(completed),'labeled_completed':len(labeled),'labeled_attempted':len(labels),
            'correct':correct,'accuracy_completed':round(correct/len(labeled),4) if labeled else None,
            'correct_per_labeled_attempt':round(correct/len(labels),4) if labels else None,
            'verdicts':dict(Counter(r['quality']['verdict'] or 'missing' for r in rows)),
            'false_benign':sum(r['quality']['verdict']=='benign' and r['quality']['expected_verdict'] in {'malicious','inconclusive'} for r in labeled),
            'malicious_as_inconclusive':sum(r['quality']['verdict']=='inconclusive' and r['quality']['expected_verdict']=='malicious' for r in labeled),
            'invalid_final_reference_runs':sum(not r['quality']['references_valid'] for r in completed),
            'expected_tool_selected_runs':sum(r.get('expected_tool_selected') is True for r in completed),
            'expected_tool_labeled_runs':sum(r.get('expected_tool_selected') is not None for r in completed),
            'elapsed_all':distribution(r['seconds'] for r in rows),
            'elapsed_completed':distribution(r['seconds'] for r in completed),
            'elapsed_nonfallback':distribution(r['seconds'] for r in substantive),
            'model_calls':distribution(r['audit'].get('model_calls') for r in rows),
            'tool_calls':distribution(r['audit'].get('tool_calls') for r in rows),
            'model_seconds_sum':distribution(r['audit'].get('model_seconds_sum') for r in rows),
            'tool_seconds_sum':distribution(r['audit'].get('tool_seconds_sum') for r in rows),
            'prompt_tokens':distribution(r['audit'].get('prompt_tokens') for r in rows),
            'output_tokens':distribution(r['audit'].get('output_tokens') for r in rows),
            'target_180s_completed':sum(r['seconds']<=180 for r in completed),
            'over_budget_runs':sum(r['seconds']>r['limits']['seconds'] for r in rows)}


def summarize(rows):
    groups=defaultdict(list)
    for row in rows:
        for key in (('engine',row['engine']),('case_engine',row['case'],row['engine']),('dataset_engine',row['dataset'],row['engine']),
                    ('residency_engine',row['residency_before'],row['engine'])):
            groups[key].append(row)
    pairs=defaultdict(dict)
    for row in rows:
        pairs[(row['case'],row['repeat'])][row['engine']]=row
    eligible=[]
    for pair in pairs.values():
        if {'legacy','adaptive_v3'} <= pair.keys():
            a,b=pair['legacy'],pair['adaptive_v3']
            if a['workflow_completed'] and b['workflow_completed']:
                eligible.append({'case':a['case'],'repeat':a['repeat'],'delta_seconds_v3_minus_v1':round(b['seconds']-a['seconds'],3),
                    'same_verdict':a['quality']['verdict']==b['quality']['verdict'],
                    'both_nonfallback':not (a['quality']['fallback'] or b['quality']['fallback']),
                    'same_residency':a['residency_before']==b['residency_before']!='unknown'})
    return {'groups':[{'group':list(key),**summarize_group(value)} for key,value in sorted(groups.items())],
            'paired_completed':eligible,'paired_delta_seconds':distribution(x['delta_seconds_v3_minus_v1'] for x in eligible),
            'paired_nonfallback_delta_seconds':distribution(x['delta_seconds_v3_minus_v1'] for x in eligible if x['both_nonfallback']),
            'paired_same_residency_delta_seconds':distribution(x['delta_seconds_v3_minus_v1'] for x in eligible if x['same_residency'])}
