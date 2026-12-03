"""V2 context-only projection. Never mutate, delete, or assert truth of stored evidence."""
import json
import re
from agents.investigation_context import evidence_summary, bounded, contains_excerpt

FACTS = {'trigger', 'observed', 'aggregate'}
AVAILABLE = {'observed', 'retained_alert'}

def size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))

def words(value):
    return set(re.findall(r'[a-z0-9_./:-]{3,}', str(value).casefold()))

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

def compact_fact(e, *, preserve=False):
    if preserve:
        return evidence_summary(e, preserve=True)
    full=evidence_summary(e); d=full['data']; raw=key_data(e); out={}
    # Field ordering is intentional: never drop structured commands in favor of PAM/session metadata.
    for k in ('agent','log_type','event_role','kernel_module_activity','rootkit_snapshot','rootkit_telemetry_summary','listener_changes','flow_summary','dns_summary','authentication_summary','privilege','process','file_path','file_change','src_ip','dst_ip','dns','http','zeek_connection','audit','rule','username','auth_outcome','log_excerpt'):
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
    return {'evidence_id':full['evidence_id'],'kind':full['kind'],'event_time':full.get('event_time'),
            'source_record_id':full['source_record_id'],'data':out}

SUMMARY_KEYS = ('authentication_summary', 'flow_summary', 'dns_summary', 'rootkit_telemetry_summary')
# Only shorten verbose explanatory fields; never remove zero, false, counts, scope,
# identities or timestamps. A compact view is not a new evidence record.
PROSE_KEYS = {'coverage', 'interpretation', 'timestamp_basis', 'rate_basis',
              'sample_selection', 'observation_limit', 'count_unit'}


def condensed_aggregate(e):
    if e.get('evidence_type') != 'aggregate':
        return None
    raw = key_data(e)
    def compact(value, key=None):
        if isinstance(value, dict):
            return {k: compact(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [compact(v) for v in value]
        if key in PROSE_KEYS and isinstance(value, str):
            return bounded(value, text=150)
        return value
    summaries = {k: compact(raw[k]) for k in SUMMARY_KEYS if isinstance(raw.get(k), dict)}
    if not summaries:
        return None
    full = evidence_summary(e, preserve=True)
    # Keep explicit completeness flags and outer scope when present.
    summaries.update({k: raw[k] for k in ('scope', 'summary_truncated', 'details_truncated') if k in raw})
    data = {**full['data'], **summaries}
    view = {**full, 'data': data}
    if data != full['data']:
        view['summary_excerpted'] = True
    return view


def query_order(actions):
    """Newest actions first, one fact per query per pass; aggregate before samples."""
    lanes, seen = [], set()
    for action in actions:
        if action.get('status') not in {'ok', 'empty', 'truncated'}:
            continue
        refs = action.get('evidence_ids') or []
        aggregate = (action.get('observations') or {}).get('aggregate_evidence_id')
        lane = list(dict.fromkeys(([aggregate] if aggregate else []) + list(refs)))
        key = tuple(lane)
        if lane and key not in seen:
            lanes.append(lane)
            seen.add(key)
    return list(dict.fromkeys(lane[depth] for depth in range(max(map(len, lanes), default=0))
                              for lane in lanes if depth < len(lane)))


def ordered_evidence(evidence, *, question='', preferred=(), required=(), first=()):
    """Mandatory exact facts, trigger, query-balanced facts, then existing ranking."""
    by_id = {e['evidence_id']: e for e in evidence if e.get('evidence_type') in FACTS}
    ranked = rank_evidence(evidence, question, preferred)
    ids = list(dict.fromkeys([*required,
        *(e['evidence_id'] for e in ranked if e['evidence_type'] == 'trigger'),
        *first, *(e['evidence_id'] for e in ranked)]))
    return [by_id[ref] for ref in ids if ref in by_id]


def fact_views(e, *, preserve=False):
    if preserve:
        yield compact_fact(e, preserve=True)
        return
    # Keep full numeric/boolean fields in the preferred aggregate view.
    # If it still does not fit, leave the record out rather than erase counts.
    condensed = condensed_aggregate(e)
    yield condensed if condensed is not None else compact_fact(e)


def pack_ranked(evidence, allowance, *, question='', preferred=(), guidance_budget=500,
                required=(), required_guidance=(), first=()):
    """Bounded context projection; raw records and IDs are never mutated."""
    ordered = ordered_evidence(evidence, question=question, preferred=preferred,
                               required=required, first=first)
    required, required_guidance = set(required), set(required_guidance)
    guides = [e for e in evidence if e.get('evidence_type') == 'guidance']
    guides.sort(key=lambda e: e['evidence_id'] not in required_guidance)
    if required_guidance:
        guidance_budget = max(guidance_budget, min(700, allowance//2))
    total = sum(e.get('evidence_type') in FACTS for e in evidence)
    packet = {'evidence': [], 'guidance': [], 'allowed_factual_evidence_ids': [],
              'context_coverage': {'factual_evidence_items_available': total,
                  'factual_evidence_items_in_context': 0, 'guidance_available': len(guides),
                  'guidance_in_context': 0, 'duplicates_omitted': total-len(ordered)},
              'context_truncated': True}

    def add_fact(e):
        ref = e['evidence_id']
        for item in fact_views(e, preserve=ref in required):
            packet['evidence'].append(item)
            packet['allowed_factual_evidence_ids'].append(ref)
            if size(packet)+32 <= allowance:
                return
            packet['evidence'].pop()
            packet['allowed_factual_evidence_ids'].pop()

    for e in ordered:
        if e['evidence_id'] in required:
            add_fact(e)
    for e in guides[:max(2, len(required_guidance))]:
        item = {'guidance_id': e['evidence_id'], 'text': bounded(key_data(e).get('text',''),
                    text=120 if required_guidance else 240), 'use': 'reference only'}
        if size(packet['guidance']+[item]) <= guidance_budget and size(packet)+size(item)+8 <= allowance:
            packet['guidance'].append(item)
    for e in ordered:
        if e['evidence_id'] not in required:
            add_fact(e)
    packet['context_coverage'].update(factual_evidence_items_in_context=len(packet['evidence']),
                                      guidance_in_context=len(packet['guidance']))
    packet['context_truncated'] = (len(packet['evidence']) < total or len(packet['guidance']) < len(guides)
        or any(e.get('summary_excerpted') or contains_excerpt(e) for e in packet['evidence']))
    return packet
