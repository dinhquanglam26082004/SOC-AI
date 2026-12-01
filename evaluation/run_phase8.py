"""Phase 8: paired legacy/adaptive V2 benchmark over isolated retained telemetry."""
import argparse
import csv
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from evaluation.phase8_cases import builtin_cases, fingerprint, load_manifest, validate_cases
from evaluation.phase8_metrics import audit_metrics, quality_metrics, summarize


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n',encoding='utf-8')


def git_revision():
    try:
        return subprocess.check_output(['git','rev-parse','HEAD'],text=True,stderr=subprocess.DEVNULL).strip()
    except (OSError,subprocess.SubprocessError):
        return None


def resident_model(host, model):
    # Read-only status probe; do not unload a model or run warm-up inference.
    try:
        import requests
        response=requests.get(host.rstrip('/')+'/api/ps',timeout=3)
        response.raise_for_status()
        rows=response.json()['models']
        names={r.get(k) for r in rows for k in ('name','model')}
        return 'resident' if model in names else 'not_listed'
    except Exception:
        return 'unknown'


def prepare(case):
    from wazuh_integration.mapper import map_wazuh_alert, is_security_alert
    records=[map_wazuh_alert(deepcopy(raw)) for raw in case['events']]
    if not is_security_alert(records[case['trigger_index']]):
        raise ValueError(f"{case['id']}: selected trigger is not a security alert")
    if len({r['id'] for r in records})!=len(records):
        raise ValueError(f"{case['id']}: duplicate mapped record IDs; deduplicate explicitly")
    return records


def run_case(case, records, engine, repeat, limits, model, host, include_report=False):
    from agents.investigation_graph import InvestigationGraph
    from agents.investigation_store import InvestigationStore
    from common.event_store import EventStore
    result={'case':case['id'],'scenario':case['scenario'],'dataset':case['dataset'],
            'dataset_sha256':fingerprint(case),'repeat':repeat,'engine':engine,'limits':limits.model_dump(),
            'model':model,'workflow_completed':False,'error':None,'audit':{},
            'expected_tool':case['expected_tool'],'expected_tool_selected':None,
            'ground_truth_basis':case['ground_truth_basis']}
    required=[records[i]['id'] for i in case['required_event_indexes']]
    report=None; evidence=[]; run=None
    with TemporaryDirectory(prefix='soc-phase8-') as folder:
        path=Path(folder)
        # Neither database is shared with another run or the real installation.
        store=EventStore(path/'events.sqlite3')
        audit=InvestigationStore(path/'audit.sqlite3')
        for record in deepcopy(records):
            store.accept(record,False)
        alert_id=records[case['trigger_index']]['id']
        alert=store.get(alert_id)
        if alert is None:
            raise RuntimeError('Trigger was not retained by EventStore')
        graph=InvestigationGraph(store,audit,checkpoint_path=path/'checkpoints.sqlite3',model=model,limits=limits)
        result['residency_before']=resident_model(host,model)
        previous=os.environ.get('SOC_AI_INVESTIGATION_ENGINE')
        os.environ['SOC_AI_INVESTIGATION_ENGINE']=engine
        started=time.monotonic()
        try:
            report=graph.run_alert(alert,force_new=True)
        except Exception as exc:
            result['error']={'type':type(exc).__name__,'code':getattr(exc,'code',None)}
            if include_report:
                result['error']['detail']=str(exc)[:1000]
        finally:
            result['seconds']=round(time.monotonic()-started,3)
            if previous is None:
                os.environ.pop('SOC_AI_INVESTIGATION_ENGINE',None)
            else:
                os.environ['SOC_AI_INVESTIGATION_ENGINE']=previous
        result['residency_after']=resident_model(host,model)
        run=audit.current(alert_id)
        if run:
            result['dossier_status']=run['status']
            marker=(report or {}).get('investigation_engine') or run['summary'].get('investigation_engine')
            # The legacy path in Phase 7 deliberately has no engine marker.
            actual=marker or 'legacy'
            result['actual_engine']=actual
            if actual!=engine:
                result['error']={'type':'EngineMismatch','code':'engine_marker_mismatch'}
            evidence=audit.evidence(run['id'])
            result['audit']=audit_metrics(audit,run['id'])
            result['stop_reason']=run['summary'].get('stop_reason')
            result['dossier_seconds']=round(max(0,(run['summary'].get('finished_at') or run['updated'])-run['started']),3)
            result['workflow_completed']=bool(report and run['status']=='completed' and actual==engine and result['error'] is None)
        result['quality']=quality_metrics(report,evidence,case['expected_verdict'],required)
        if case['expected_tool'] is not None and run:
            result['expected_tool_selected']=case['expected_tool'] in result['audit'].get('tool_names',{})
        if include_report:
            result['report']=report
            result['evidence']=evidence
            if run:
                with audit.connect() as db:
                    result['plan_history']=[{'version':r['version'],'draft':json.loads(r['draft']),
                        'triage':json.loads(r['triage'])} for r in db.execute('SELECT version,draft,triage FROM investigation_plans WHERE incident_id=? ORDER BY version',(run['id'],))]
                    result['task_history']=[dict(r) for r in db.execute('SELECT plan_version,task_id,status,reason,attempts FROM investigation_tasks WHERE incident_id=? ORDER BY plan_version,task_id',(run['id'],))]
    return result


def save_outputs(output, rows):
    summary=summarize(rows)
    write_json(output/'summary.json',summary)
    fields=['case','scenario','dataset','repeat','engine','actual_engine','residency_before','seconds','workflow_completed',
            'fallback','verdict','expected_verdict','verdict_match','model_verdict','needs_analyst','stop_reason','model_calls',
            'tool_calls','model_seconds_sum','tool_seconds_sum','prompt_tokens','output_tokens','model_load_seconds',
            'replan_attempts','batches','cache_hits','cache_hit_rate_per_requested_action','initial_task_count','latest_task_count',
            'unknown_reference_count','nonfactual_reference_count','finding_count','required_record_collection_rate',
            'required_record_citation_rate','expected_tool_selected','error_code']
    with (output/'runs.csv').open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore')
        writer.writeheader()
        for r in rows:
            writer.writerow({**r,**r['quality'],**r['audit'],'stop_reason':r.get('stop_reason') or r['quality'].get('stop_reason'),
                             'error_code':(r.get('error') or {}).get('code') or (r.get('error') or {}).get('type')})
    with (output/'analyst_review.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['case','repeat','engine','plan_relevant_0_2','tool_relevant_0_2','evidence_semantic_support_0_2',
                'conclusion_justified_0_2','adaptation_0_2_or_NA','notes']
        writer=csv.DictWriter(f,fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow({k:r[k] for k in ('case','repeat','engine')})
    lines=['# SOC-AI Phase 8 benchmark (measured runs only)','',
           '| Engine | Runs | Completed | Nonfallback | Mean all (s) | Median all (s) | p95 (s) | Correct / labeled completed | False benign |',
           '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    def show(x): return 'N/A' if x is None else str(x)
    for g in summary['groups']:
        if g['group'][0]!='engine': continue
        d=g['elapsed_all']
        lines.append(f"| {g['group'][1]} | {g['runs']} | {g['workflow_completed']} | {g['nonfallback_reports']} | {show(d['mean'])} | {show(d['median'])} | {show(d['p95'])} | {g['correct']} / {g['labeled_completed']} | {g['false_benign']} |")
    lines+=['','Paired V2−V1 mean elapsed delta (completed pairs): '+show(summary['paired_delta_seconds']['mean'])+' s.',
            'Paired V2−V1 mean (both nonfallback): '+show(summary['paired_nonfallback_delta_seconds']['mean'])+' s.',
            'Negative delta means V2 faster. Inspect case-level and residency-level results in summary.json.',
            '', 'Timing excludes fixture ingestion, queue wait, status probes and subsequent response/playbook generation.',
            'Model residency is observed via /api/ps, not a guaranteed controlled cold/warm condition.',
            'P95 is withheld for fewer than 20 samples. Reference validity is not semantic correctness.',
            'Do not mix synthetic detector-only cases with confirmed attack cases when interpreting accuracy.',
            'Analyst grading remains manual; use analyst_review.csv and (if enabled) the retained report/evidence in runs.jsonl.']
    (output/'report.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',type=Path,help='Use only user-supplied cases from a JSON manifest')
    p.add_argument('--case',action='append',help='Case ID; repeat to select more than one')
    p.add_argument('--engine',choices=['both','legacy','adaptive_v2'],default='both')
    p.add_argument('--repeats',type=int,default=3)
    p.add_argument('--seconds',type=float,default=300)
    p.add_argument('--model-calls',type=int,default=10)
    p.add_argument('--tool-calls',type=int,default=12)
    p.add_argument('--tool-seconds',type=float,default=15)
    p.add_argument('--rounds',type=int,default=3,help='Legacy round bound; V2 uses its own batch limit')
    p.add_argument('--context-chars',type=int,default=9000)
    p.add_argument('--model',help='Override model for both engines')
    p.add_argument('--output',type=Path,required=True,help='New directory; never overwrite prior measurements')
    p.add_argument('--live',action='store_true',help='Explicitly invoke the configured Ollama model')
    p.add_argument('--include-report',action='store_true',help='Retain report, evidence and plan history; may contain sensitive telemetry')
    args=p.parse_args(argv)
    if args.repeats<1: p.error('--repeats must be positive')
    try:
        cases=validate_cases(load_manifest(args.manifest) if args.manifest else builtin_cases())
        if args.case:
            missing=set(args.case)-{c['id'] for c in cases}
            if missing: raise ValueError('Unknown cases: '+', '.join(sorted(missing)))
            cases=[c for c in cases if c['id'] in args.case]
        if not cases: raise ValueError('No cases selected')
        prepared=[(c,prepare(c)) for c in cases]
        from agents.investigation_schema import Limits
        from common.config import OLLAMA_MODEL, OLLAMA_HOST, resolve_model
        limits=Limits(progress_mode=False,rounds=args.rounds,model_calls=args.model_calls,tool_calls=args.tool_calls,
                      seconds=args.seconds,tool_seconds=args.tool_seconds,context_chars=args.context_chars,repair_calls=1)
    except (ValueError,OSError,ImportError) as exc:
        p.error(str(exc))
    model=resolve_model(args.model) if args.model else OLLAMA_MODEL
    engines=['legacy','adaptive_v2'] if args.engine=='both' else [args.engine]
    metadata={'phase':8,'mode':'live' if args.live else 'validate_only','created_at':datetime.now(timezone.utc).isoformat(),
              'git_commit':git_revision(),'python':sys.version.split()[0],'platform':platform.platform(),
              'processor':platform.processor(),'logical_cpus':os.cpu_count(),'model':model,'engines':engines,
              'limits':limits.model_dump(),'repeats':args.repeats,'include_report':args.include_report,
              'ollama_settings':{k:os.getenv(k,default) for k,default in [('OLLAMA_NUM_CTX','4096'),('OLLAMA_NUM_PREDICT','1024'),
                   ('OLLAMA_KEEP_ALIVE','server_default'),('SOC_AI_V2_FINAL_RESERVE_SECONDS','45'),('SOC_AI_V2_BATCHES_PER_TASK','3'),('SOC_AI_V2_MAX_REPLANS','2')]},
              'cases':[{'id':c['id'],'scenario':c['scenario'],'dataset':c['dataset'],'sha256':fingerprint(c),
                         'event_count':len(records),'expected_verdict':c['expected_verdict'],'ground_truth_basis':c['ground_truth_basis']} for c,records in prepared],
              'planned_runs':len(cases)*len(engines)*args.repeats}
    args.output.mkdir(parents=True,exist_ok=False)
    write_json(args.output/'metadata.json',metadata)
    print(f"{len(cases)} cases; {metadata['planned_runs']} planned runs; model={model}",flush=True)
    if not args.live:
        print('Validation only: no model calls and no benchmark results. Add --live with a new output directory.',flush=True)
        return
    rows=[]
    # Alternate which engine goes first across pairs to reduce order bias. Runs are serial.
    try:
        with (args.output/'runs.jsonl').open('x',encoding='utf-8') as stream:
            for repeat in range(1,args.repeats+1):
                for index,(case,records) in enumerate(prepared):
                    order=engines if (index+repeat)%2 else list(reversed(engines))
                    for engine in order:
                        print(f"START {case['id']} #{repeat} {engine}",flush=True)
                        item=run_case(case,records,engine,repeat,limits,model,OLLAMA_HOST,args.include_report)
                        stream.write(json.dumps(item,ensure_ascii=False)+'\n'); stream.flush()
                        rows.append(item)
                        print(f"END {case['id']} #{repeat} {engine}: {item['seconds']}s {item['quality']['verdict']} completed={item['workflow_completed']}",flush=True)
    finally:
        # Preserve completed measurements even when the user stops the experiment.
        save_outputs(args.output,rows)


if __name__=='__main__':
    main()
