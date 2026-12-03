"""V2 context-only projection. Never mutate, delete, or assert truth of stored evidence."""
import json
import re
import unicodedata
from agents.investigation_context import evidence_summary, bounded, contains_excerpt

FACTS = {'trigger', 'observed', 'aggregate'}
AVAILABLE = {'observed', 'retained_alert'}

def size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))

def words(value):
    return set(re.findall(r'[\w./:-]{3,}', unicodedata.normalize('NFKC', str(value)).casefold()))

def key_data(item):
    return item.get('data') or {}

def rank_evidence(evidence, question='', preferred=()):
    """Prefer distinct typed observations over repetitive session logs or AI citations."""
    preferred = set(preferred)
    evidence = [e for e in evidence if e.get('evidence_type') in FACTS]
    trigger = next((e for e in evidence if e['evidence_type'] == 'trigger'), None)
    terms = words(question) | words((key_data(trigger or {}).get('rule') or {}).get('description', ''))
    # Repeated artifact/working-directory relationships between distinct commands
    # matter more than unrelated session noise. This is not a malware signature.
    cmd_groups = {}
    for e in evidence:
        p = key_data(e).get('privilege') or {}
        if p.get('command') and p.get('pwd'):
            cmd_groups.setdefault(p['pwd'], set()).add(p['command'])
    def score(e):
        d = key_data(e); p = d.get('privilege') or {}; a = d.get('audit') or {}
        command = p.get('command') or a.get('command') or d.get('command')
        typed = sum(bool(d.get(k)) for k in ('kernel_module_activity','rootkit_snapshot','rootkit_telemetry_summary','listener_changes','file_change','dns_summary','flow_summary','authentication_summary'))
        detail = bool(d.get('details_requested'))
        meaningful = bool(command or d.get('process') or d.get('file_path') or d.get('dns') or d.get('http') or d.get('zeek_connection'))
        relevance = min(4,len(terms & words(' '.join(str(v) for v in (command, d.get('process'),d.get('file_path'),(d.get('rule') or {}).get('description'),d.get('full_log'))))))
        return (e['evidence_type']=='trigger', 8*typed + 7*bool(command) + 4*meaningful + 3*detail + 2*(e['evidence_type']=='aggregate') + relevance + (3 if command and len(cmd_groups.get(p.get("pwd"), ())) > 1 else 0) + (e['evidence_id'] in preferred), e.get('event_time') or '', e['evidence_id'])
    seen = set(); ordered = []
    for e in sorted(evidence,key=score,reverse=True):
        d=key_data(e); raw=d.get('full_log'); agent=(d.get('agent') or {}).get('id')
        # Exact raw line, same agent and timestamp only. Distinct observations stay distinct.
        key=(e['evidence_type'],agent,e.get('event_time'),raw) if raw and agent and e.get('event_time') and not any(d.get(k) for k in ('details_requested','rootkit_snapshot','kernel_module_activity','rootkit_telemetry_summary')) else ('id',e['evidence_id'])
        if key not in seen:
            seen.add(key); ordered.append(e)
    return ordered

def compact_fact(e):
    full=evidence_summary(e); d=full['data']; raw=key_data(e); out={}
    # Field ordering is intentional: never drop structured commands in favor of PAM/session metadata.
    for k in ('event_role','kernel_module_activity','rootkit_snapshot','rootkit_telemetry_summary','listener_changes','flow_summary','dns_summary','authentication_summary','privilege','process','file_path','file_change','src_ip','dst_ip','dns','http','zeek_connection','audit','rule','username','auth_outcome','log_excerpt'):
        v=d.get(k)
        if v in (None,{},'',[]): continue
        if k=='privilege' and isinstance(v,dict):
            v={n:v[n] for n in ('command','srcuser','dstuser','pwd','tty') if n in v}
        if k=='rule' and isinstance(v,dict):
            v={n:v[n] for n in ('id','description') if n in v}
        if k=='log_excerpt' and (out.get('privilege') or {}).get('command'):
            # Exact command + actor and target already present; avoid duplicate prose.
            continue
        out[k]=bounded(v,text=180 if k=='log_excerpt' else 220,width=12,depth=4)
    if (out.get('privilege') or {}).get('command'):
        out['event_role']='privileged_command_request'
        # Preserve command, actor, target, working directory and exact record ID;
        # avoid redundant user/unknown authentication labels and rule prose.
        out.pop('username',None)
        if out.get('auth_outcome')=='unknown': out.pop('auth_outcome')
        if isinstance(out.get('rule'),dict): out['rule']={k:v for k,v in out['rule'].items() if k=='id'}
    if raw.get('details_requested') and d.get('event_details'):
        out['event_details']=bounded(d['event_details'],text=120,width=5,depth=3)
    if raw.get('summary_truncated') or raw.get('details_truncated') or contains_excerpt(out):
        out['summary_excerpted']=True
    return {'evidence_id':full['evidence_id'],'kind':full['kind'],'event_time':full.get('event_time'),'data':out}

SUMMARY_KEYS=('authentication_summary','flow_summary','dns_summary','rootkit_telemetry_summary')

def _drop_empty(value):
    if isinstance(value,dict):
        kept={k:_drop_empty(v) for k,v in value.items() if k!='_omitted_fields'}
        return {k:v for k,v in kept.items() if v not in (None,'',[],{},0,False)}
    if isinstance(value,list):
        return [_drop_empty(v) for v in value]
    return value

def condensed_aggregate(e):
    """Second, smaller view of an aggregate when its compact form does not fit.

    Generic for every summary type: zero/false/empty fields are omitted and
    flagged, the query scope (already in the packet) and boilerplate prose are
    dropped, and the interpretation is shortened. One aggregate replaces many
    raw records, so it must not lose its place to them for lack of space.
    """
    raw=key_data(e); out={}
    for k in SUMMARY_KEYS:
        summary=raw.get(k)
        if not isinstance(summary,dict):
            continue
        summary=_drop_empty({n:v for n,v in summary.items() if n!='scope'})
        for n,v in list(summary.items()):
            if isinstance(v,str) and len(v)>60 and n!='interpretation':
                summary.pop(n)  # boilerplate caveats; the interpretation keeps the key one
        if 'interpretation' in summary:
            summary['interpretation']=bounded(summary['interpretation'],text=110)
        out[k]=bounded(summary,text=110,width=16,depth=4)
    if not out:
        return None
    out['zero_or_false_fields_omitted']=True
    return {'evidence_id':e['evidence_id'],'kind':e['evidence_type'],'event_time':e.get('event_time'),'data':out}

def pack_ranked(evidence, allowance, *, question='', preferred=(), guidance_budget=500, first=()):
    """Budget complete JSON, with explicit omissions. Guidance never enters factual IDs.

    ``first`` lists evidence IDs to try before the ranked remainder, in that order.
    """
    ordered=rank_evidence(evidence,question,preferred)
    if first:
        position={ref:i for i,ref in enumerate(dict.fromkeys(first))}
        ordered=sorted(ordered,key=lambda e:(e['evidence_type']!='trigger',position.get(e['evidence_id'],len(position))))
    total=sum(e.get('evidence_type') in FACTS for e in evidence)
    guides=[e for e in evidence if e.get('evidence_type')=='guidance']
    packet={'evidence':[],'guidance':[],'allowed_factual_evidence_ids':[], 'context_coverage':{'factual_evidence_items_available':total,'factual_evidence_items_in_context':0,'guidance_available':len(guides),'guidance_in_context':0,'duplicates_omitted':total-len(ordered)},'context_truncated':True}
    # Reserve a small independent allowance for already retrieved references.
    for e in guides[:2]:
        # Account for UTF-8 and the envelope; do not silently lose every retrieved passage.
        for width in (240,160,80,40):
            item={'guidance_id':e['evidence_id'],'text':bounded(key_data(e).get('text',''),text=width),'use':'reference only'}
            if size(packet['guidance']+[item])<=guidance_budget and size(packet)+size(item)+8<=allowance:
                packet['guidance'].append(item)
                break
    for e in ordered:
        for item in (compact_fact(e), condensed_aggregate(e) if e.get('evidence_type')=='aggregate' else None):
            if item is None:
                continue
            packet['evidence'].append(item);packet['allowed_factual_evidence_ids'].append(item['evidence_id'])
            if size(packet)+32<=allowance:
                break
            packet['evidence'].pop();packet['allowed_factual_evidence_ids'].pop()
    packet['context_coverage'].update(factual_evidence_items_in_context=len(packet['evidence']),guidance_in_context=len(packet['guidance']))
    packet['context_truncated']=len(packet['evidence'])<total or len(packet['guidance'])<len(guides) or any(contains_excerpt(e) for e in packet['evidence'])
    return packet
