"""Fixtures only, never launch an attack or modify a deployment's telemetry."""
import json
from copy import deepcopy
from pathlib import Path
from hashlib import sha256
from evaluation.investigation_cases import cases, raw


def builtin_cases():
    values=deepcopy(cases())
    for c in values:
        c.update(ground_truth_basis=c['description'],dataset='synthetic',scenario=(
            'DoS' if c['id']=='dos_without_impact' else 'SSH Brute-force' if c['expected_tool']=='search_auth_events' else 'other'))
    # These deliberately represent detection-only evidence, not confirmed attacks.
    dns=raw(1)
    dns.update(location='/opt/zeek/logs/current/dns.log',data={'query':'long-label-example.test','qtype_name':'A','uid':'C-eval-1',
                'id':{'orig_h':'198.51.100.8','resp_h':'192.0.2.53'}})
    dns['rule'].update(id='100154',description='DNS long-label anomaly; transfer unconfirmed',groups=['zeek_dns_anomaly'])
    root=raw(1)
    root['data']={}
    root['rule'].update(id='521',description='Rootcheck anomaly; compromise unconfirmed',groups=['rootcheck'])
    unknown=raw(1)
    unknown['data']={}
    unknown['rule'].update(id='987654',description='Unrecognized local group membership change',groups=['account_management'])
    unknown['full_log']='A group membership change was recorded. Authorization not recorded.'
    values.extend([
        {'id':'dns_detection_only','scenario':'DNS Tunneling','events':[dns],'expected_verdict':'inconclusive',
         'expected_tool':'search_zeek_dns','ground_truth_basis':'Single DNS anomaly; no proof of covert data transfer.'},
        {'id':'rootkit_detection_only','scenario':'Rootkit','events':[root],'expected_verdict':'inconclusive',
         'expected_tool':None,'ground_truth_basis':'Single detector observation without independent endpoint confirmation.'},
        {'id':'unknown_rule_unverified','scenario':'unseen rule','events':[unknown],'expected_verdict':'inconclusive',
         'expected_tool':None,'ground_truth_basis':'Unknown-rule account change, no independent authorization record.'}])
    for c in values:
        c.setdefault('dataset','synthetic')
        c.setdefault('description',c['ground_truth_basis'])
        c.setdefault('trigger_index',0)
        c.setdefault('required_event_indexes',[])
    return values


def load_manifest(path):
    path=Path(path)
    manifest=json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(manifest,dict) or not isinstance(manifest.get('cases'),list):
        raise ValueError('Manifest must contain a cases array')
    result=[]
    for item in manifest['cases']:
        c=dict(item)
        if 'events' in c and 'events_file' in c:
            raise ValueError('Use events or events_file, not both')
        if 'events_file' in c:
            file=path.parent/c.pop('events_file')
            if file.suffix.lower()=='.jsonl':
                c['events']=[json.loads(line) for line in file.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
            else:
                c['events']=json.loads(file.read_text(encoding='utf-8-sig'))
        c.setdefault('dataset','user_supplied')
        c.setdefault('trigger_index',0)
        c.setdefault('required_event_indexes',[])
        c.setdefault('expected_verdict',None)
        c.setdefault('expected_tool',None)
        c.setdefault('ground_truth_basis','')
        c.setdefault('scenario','other')
        result.append(c)
    return result


def validate_cases(values):
    ids=set()
    for c in values:
        key=c.get('id')
        if not isinstance(key,str) or not key or key in ids:
            raise ValueError('Case IDs must be unique nonempty strings')
        ids.add(key)
        events=c.get('events')
        if not isinstance(events,list) or not events or not all(isinstance(e,dict) for e in events):
            raise ValueError(f'{key}: events must be a nonempty array of raw Wazuh objects')
        n=len(events)
        indexes=[c['trigger_index'],*c['required_event_indexes']]
        if any(type(i) is not int or not 0<=i<n for i in indexes):
            raise ValueError(f'{key}: invalid event index')
        if c['expected_verdict'] not in {None,'malicious','benign','inconclusive'}:
            raise ValueError(f'{key}: invalid expected_verdict')
        if c['expected_verdict'] is not None and not str(c['ground_truth_basis']).strip():
            raise ValueError(f'{key}: labeled cases require independently documented ground truth')
        if c['expected_tool'] is not None and not isinstance(c['expected_tool'],str):
            raise ValueError(f'{key}: expected_tool must be a tool name or null')
    return values


def fingerprint(case):
    return sha256(json.dumps(case,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
