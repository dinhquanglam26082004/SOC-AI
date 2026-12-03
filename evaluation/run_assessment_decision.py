"""Opt-in local-model replay over SQLite snapshots; never opens runtime DB paths.

Run inside the app environment with PYTHONPATH pointing at the candidate source.
This is a bounded Assessment/Decision quality probe, not a full incident benchmark.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import time

from agents.investigation_inputs import InvestigationInputs
from agents.investigation_investigator import AdaptiveInvestigator
from agents.investigation_findings import FindingsBoard
from agents.investigation_executor import TaskAction, TaskToolExecutor
from agents.investigation_schema import Limits
from agents.investigation_store import InvestigationStore
from agents.investigation_tools import MODELS
from common.event_store import EventStore


def fixture_plan(question, malicious, benign, sources):
    triage = {'facts':[{'value':'Có cảnh báo cần kiểm chứng.','origin':'alert'}], 'entities':[], 'queries':[], 'hypotheses':[
        {'id':'H1','explanation':malicious,'kind':'malicious','origins':['alert']},
        {'id':'H2','explanation':benign,'kind':'benign','origins':['alert']}],
        'gaps':[{'id':'G1','question':question,'hypotheses':['H1','H2']}]}
    plan = {'objective':question,'limitations':[], 'tasks':[{
        'id':'T1','objective':question,'question':question,'gap':'G1','hypotheses':['H1','H2'],
        'rationale':'Đối chiếu dữ liệu đã lưu, không coi mapping là bằng chứng.',
        'origins':['alert'],'required_evidence':['Hành vi, nguồn, thời gian và giới hạn quan sát.'],
        'candidate_sources':sources,'priority':'high','dependencies':[],
        'completion_criteria':'Phân tích dữ liệu quan sát, đánh giá các cách giải thích và nêu giới hạn còn lại.'}]}
    return plan, triage


def run(args):
    output = Path(args.output); output.mkdir(parents=True,exist_ok=True)
    # Explicit snapshot-only path guard, including the event store which may
    # initialize indexes. No inference or tool writes touch live investigations.
    for path in (args.events,args.audit):
        if '/runtime/' in str(Path(path).resolve()).replace('\\','/'):
            raise ValueError('Use snapshots outside the runtime volume')
    source=sqlite3.connect('file:'+str(Path(args.audit).resolve())+'?mode=ro',uri=True)
    source.row_factory=sqlite3.Row
    events=EventStore(args.events)
    all_results=[]
    for scenario,iid in [('rootkit','INV-032fcdc7254b427aa897ec7bf6d64f85'),
                         ('dns','INV-724f0ee0834a479a9cfd604d12ca4782'),('ssh',None)]:
        audit=InvestigationStore(output/(scenario+'.sqlite3'))
        limits=Limits(model_calls=10,tool_calls=12,seconds=600,context_chars=9000)
        seed=[]; source_batches=[]; metadata={}
        if iid:
            record=source.execute('SELECT * FROM investigations WHERE id=?',(iid,)).fetchone()
            alert=events.get(record['alert_id'])
            seed=[json.loads(r[0]) for r in source.execute('SELECT payload FROM evidence WHERE incident_id=?',(iid,))]
            metadata=json.loads(record['summary'])
            if alert is None:
                # A retained normalized alert is still original collected data.
                alert=next(e['data'] for e in seed if e['evidence_type']=='trigger')
                alert=deepcopy(alert); alert['id']=record['alert_id']
                with events.connect() as db:
                    db.execute('INSERT OR IGNORE INTO events(id,payload) VALUES(?,?)',(alert['id'],json.dumps(alert)))
        else:
            with events.connect() as db:
                rows=db.execute("SELECT e.payload FROM events e JOIN investigation_event_index x ON x.id=e.id WHERE x.category='auth' ORDER BY x.event_time DESC").fetchall()
            alerts=[json.loads(r[0]) for r in rows]
            alert=next(a for a in alerts if 'authentication_failed' in (a.get('rule') or {}).get('groups',[]))
        incident=audit.create(alert['id'],limits.model_dump())['id']
        inputs=InvestigationInputs(events,audit,incident_id=incident,agent_id=alert['agent']['id'],
                                   allowed_tools=set(MODELS)|{'search_knowledge'})
        inputs.context_bytes_per_token=1.5
        if metadata.get('mitre_context'):
            audit.update(incident,{'mitre_context':metadata['mitre_context']})
        else:
            inputs.prepare_mitre_context()
        if seed:
            with audit.connect() as db:
                for e in seed:
                    db.execute('INSERT INTO evidence VALUES(?,?,?,?,?)',(incident,e['evidence_id'],e.get('event_time'),e['evidence_type'],json.dumps(e)))
        else:
            inputs.task_tools().execute('get_alert',{'alert_id':alert['id']})
        if scenario=='rootkit':
            original=source.execute('SELECT draft,triage FROM investigation_plans WHERE incident_id=? ORDER BY version DESC LIMIT 1',(iid,)).fetchone()
            draft=json.loads(original['draft']); triage=json.loads(original['triage'])
            draft['tasks']=draft['tasks'][:1]
            # Historical audit evidence still exists although its live event
            # indexes may have expired. This probe grants retained dossier reads,
            # not an invented rootcheck source availability.
            draft['tasks'][0]['candidate_sources']=['event_store']
            source_batches=[json.loads(r[0]) for r in source.execute("SELECT result FROM calls WHERE incident_id=? AND kind='task_batch' AND state='completed' ORDER BY started",(iid,))]
            source_batches=[b for b in source_batches if b.get('actions')][:1]
        else:
            draft,triage=fixture_plan(
                'Dữ liệu có chứng minh kênh DNS tunneling hay có cách giải thích DNS hợp lệ?' if scenario=='dns' else 'Có chuỗi SSH brute force hay là sự kiện xác thực cục bộ khác?',
                'Có thể có DNS tunneling.' if scenario=='dns' else 'Có thể có dò mật khẩu SSH.',
                'DNS có thể là hoạt động khám phá dịch vụ cục bộ.' if scenario=='dns' else 'Lỗi xác thực có thể đến từ sudo cục bộ, không phải SSH.',
                ['zeek.dns'] if scenario=='dns' else ['auth'])
        queue=inputs.task_queue()
        # Expired source indexes are a property of these historical snapshots,
        # not permission to invent fresh telemetry availability.
        available=inputs.planning_sources()
        for t in draft['tasks']:
            if not any(available.get(s) in {'observed','retained_alert'} for s in t['candidate_sources']):
                t['candidate_sources']=['event_store']
        queue.submit(draft,triage,{'alert',*(e['evidence_id'] for e in seed)})
        claim=queue.claim(lease_seconds=590)
        if claim is None:
            raise ValueError('Replay task has no available source: '+str(queue.snapshot()['source_status']))
        cp=claim['checkpoint']; task=queue.resume(cp)
        executor=TaskToolExecutor(inputs,cp,task,inputs.registry())
        if source_batches:
            batch=source_batches[0]; batch.update(batch_id=executor.batch_id,plan_version=1,claim_token=cp['claim_token'])
            for a in batch['actions']:
                a['hypothesis_ids']=task['hypotheses']; a['task_id']=task['id']
        else:
            action=TaskAction(id='A1',task_id='T1',tool='summarize_dns_activity' if scenario=='dns' else 'search_auth_events',
                arguments={},question=task['question'],rationale='Đọc bản sao dữ liệu đã thu thập.',
                hypothesis_ids=task['hypotheses'],depends_on=[])
            if scenario=='dns':
                # Replay the original tool response, preserving its aggregate
                # provenance and limits instead of inventing DNS telemetry.
                row=source.execute("SELECT result,args FROM calls WHERE incident_id=? AND kind='tool' AND name='summarize_dns_activity' AND state='completed' ORDER BY started DESC LIMIT 1",(iid,)).fetchone()
                raw=json.loads(row['result']); args0=json.loads(row['args'])
                outcomes=[executor._outcome(action,raw,arguments=args0.get('arguments',args0))]
            else:
                # Raw SSH/auth rows in the snapshot are real; no simulated attack.
                raw=inputs.task_tools().execute('search_auth_events',{})
                outcomes=[executor._outcome(action,raw,arguments=inputs.task_tools().normalized_args('search_auth_events',{}))]
            batch={'task_id':'T1','plan_version':1,'claim_token':cp['claim_token'],
                   'batch_id':executor.batch_id,'status':'ok','actions':outcomes,
                   'evidence_ids':[r for a in outcomes for r in a['evidence_ids']]}
        audit.call(incident,batch['batch_id'],'task_batch','snapshot_replay',
            {'task_id':'T1','plan_version':1,'claim_token':cp['claim_token']},None,lambda:batch)
        board=FindingsBoard(inputs); board.ingest_batch(batch['batch_id'])
        inv=AdaptiveInvestigator(inputs)
        result={'scenario':scenario,'source_incident':iid,'incident_id':incident,'stages':[],
                'scope_limit':'Retained data only; SSH failures may be local sudo and DNS may be mDNS, not confirmed attack datasets.'}
        for _ in range(8):
            pending=bool(board.pending_results(1,'T1'))
            start=time.monotonic(); out=inv.run(cp,assess=True,allow_actions=True)
            result['stages'].append({'stage':out['stage'],'seconds':round(time.monotonic()-start,3),
                'status':out['status'],'error':out.get('error'),'detail':out.get('detail'),
                'validation_errors':out.get('validation_errors'),'metrics':out['metrics'],
                'assessment':out.get('assessment'),'decision':out.get('decision'),
                'actions':out['actions']})
            print(json.dumps({'scenario':scenario,**{k:out.get(k) for k in ('stage','status','error','detail')},
                              'seconds':result['stages'][-1]['seconds']},ensure_ascii=False),flush=True)
            # Stop after the first valid Decision; this probe exercises the live
            # handoff without launching an unrelated complete investigation.
            if out['stage']=='decision' and out['status']=='ok': break
            if sum(s['error'] is not None for s in result['stages'])>=2: break
        result['projection']=board.task_projection(1,'T1')
        all_results.append(result)
        (output/'results.json').write_text(json.dumps(all_results,ensure_ascii=False,indent=2),encoding='utf-8')
    return all_results


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--audit',required=True); parser.add_argument('--events',required=True)
    parser.add_argument('--output',required=True)
    run(parser.parse_args())
