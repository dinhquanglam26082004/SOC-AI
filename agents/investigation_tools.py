"""Allowlisted, bounded local reads. Log contents are untrusted observations."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import ipaddress
import re
import sqlite3
import time
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from common.log_index import utc_stamp
from common.auth_events import auth_outcome

# One outstanding retrieval at most; a timeout does not start unbounded threads.
_rag_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix='investigation-rag')
_rag_pending = None


class ScopeArgs(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    agent_id: str | None = Field(default=None, max_length=128)
    ip: str | None = Field(default=None, max_length=64)
    since: str | None = Field(default=None, max_length=64)
    until: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=20, ge=1, le=100)


class SearchArgs(ScopeArgs):
    username: str | None = Field(default=None, max_length=256)


class HttpArgs(ScopeArgs):
    host: str | None = Field(default=None, min_length=1, max_length=256)
    uri_contains: str | None = Field(default=None, min_length=1, max_length=512)
    method: str | None = Field(default=None, min_length=1, max_length=32)
    status_code: int | None = Field(default=None, ge=100, le=599)
    uid: str | None = Field(default=None, min_length=1, max_length=128)


class DnsArgs(ScopeArgs):
    query: str | None = Field(default=None, min_length=1, max_length=512,
        description='DNS name used as an anchor. Use query_mode=exact for this exact name only.')
    domain_suffix: str | None = Field(default=None, min_length=3, max_length=253,
        description='Chosen domain or suffix, including the domain and its subdomains; preferred for related activity.')
    query_mode: Literal['related', 'exact'] = Field(default='related',
        description='related searches the suffix and subdomains; exact matches only query. A parent is inferred only for names with at least four labels; otherwise supply domain_suffix explicitly.')
    qtype_name: str | None = Field(default=None, min_length=1, max_length=16)
    rcode_name: str | None = Field(default=None, min_length=1, max_length=64)
    uid: str | None = Field(default=None, min_length=1, max_length=128)


class DnsSummaryArgs(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    domain: str = Field(min_length=1, max_length=253)
    since: str = Field(min_length=1, max_length=64)
    until: str = Field(min_length=1, max_length=64)


class DnsBaselineArgs(DnsSummaryArgs):
    baseline_since: str = Field(min_length=1, max_length=64)
    baseline_until: str = Field(min_length=1, max_length=64)


class FileArgs(ScopeArgs):
    file_path: str | None = Field(default=None, min_length=1, max_length=1024)


class PrivilegeArgs(ScopeArgs):
    actor_user: str | None = Field(default=None, min_length=1, max_length=256)
    target_user: str | None = Field(default=None, min_length=1, max_length=256)


class AccountArgs(ScopeArgs):
    account: str | None = Field(default=None, min_length=1, max_length=256)
    group: str | None = Field(default=None, min_length=1, max_length=256)


class RootkitArgs(ScopeArgs):
    pid: int | None = Field(
        default=None,
        ge=1,
        le=4194304,
    )

class DetailArgs(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    evidence_id: str = Field(min_length=1, max_length=128)


class FlowSummaryArgs(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    src_ip: str = Field(min_length=1, max_length=64)
    dst_ip: str = Field(min_length=1, max_length=64)
    dst_port: int = Field(ge=1, le=65535)
    since: str = Field(min_length=1, max_length=64)
    until: str = Field(min_length=1, max_length=64)


class AlertArgs(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    alert_id: str = Field(min_length=1, max_length=256)


class RunbookArgs(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    query: str = Field(min_length=1, max_length=600)


MODELS = {'get_alert': AlertArgs, 'search_auth_events': SearchArgs,
          'search_related_alerts': SearchArgs, 'search_zeek_connections': SearchArgs,
          'search_zeek_http': HttpArgs, 'search_zeek_dns': DnsArgs,
          'search_file_changes': FileArgs, 'search_privilege_events': PrivilegeArgs,
          'search_account_events': AccountArgs,
          'summarize_zeek_flows': FlowSummaryArgs,
          'summarize_dns_activity': DnsSummaryArgs, 'compare_dns_baseline': DnsBaselineArgs,
          'search_process_events': ScopeArgs, 'search_file_access': FileArgs,
          'get_event_details': DetailArgs,
          'search_runbook': RunbookArgs,
          'search_rootkit_evidence': RootkitArgs,
          }
# Canonical tool metadata, independent of alert type and Rule ID.
# (source, compact observable capability, execution/observation limits)
# V3 sends only the capability: include the source, useful data and key boundary.
CAPABILITIES = {
    'get_alert': ('event_store', 'Original trigger alert and raw log (alert_id); not independent corroboration', 'Current alert only; system reads it on initialization'),
    'search_related_alerts': ('event_store', 'Retained alerts (ip,username), may include trigger; excludes non-alert logs', 'May include trigger; proximity is not causality'),
    'search_auth_events': ('auth', 'Login/auth records + attempt counts (username,ip=source); PAM sessions are not attempts', 'IP is source; counts only explicit results, not PAM/aggregate alerts'),
    'search_zeek_connections': ('zeek.conn', 'Zeek conn records: endpoints, ports, state, bytes; ip=either endpoint, no port filter', 'IP matches either endpoint; no live socket inspection'),
    'search_zeek_http': ('zeek.http', 'Zeek HTTP: decoded request/response metadata, URL and status filters; no encrypted payload', 'Use host,method,status_code,uri_contains,uid; encrypted content may be absent'),
    'search_zeek_dns': ('zeek.dns', 'Zeek DNS queries/answers; related by default, query_mode=exact for one name', 'Choose domain_suffix to include sibling subdomains; query_mode=exact matches one query. A parent inferred from a name is a lexical hint, not proven ownership'),
    'summarize_zeek_flows': ('zeek.conn', 'TCP totals for IP pair/port and <=30-min window; not peak rate or service impact', 'Observed scoped IPs; interval <=30 min; not peak rate or service impact'),
    'summarize_dns_activity': ('zeek.dns', 'DNS totals/distinct queries/types for domain+subdomains; not proof of tunneling', 'Domain plus subdomains; use for totals rather than returned samples; scoped interval; not proof of tunneling'),
    'compare_dns_baseline': ('zeek.dns', 'DNS domain+subdomain counts; equal nonoverlapping windows, earlier baseline', 'Requires since,until,baseline_since,baseline_until; earlier nonoverlapping baseline'),
    'search_file_changes': ('fim', 'FIM changes/hashes (file_path exact); no file reads or live /proc checks', 'Exact path; attribution requires who-data; not file reads or /proc checks'),
    'search_file_access': ('file_access', 'audit_watch_read: file reads (file_path exact), actor/executable if logged', 'Exact audit file name; only collected audit_watch_read records'),
    'search_process_events': ('process', 'audit_command only: command/executable; not all commands or live /proc', 'Retained audit_command records; cannot prove PID visibility or parentage if not recorded'),
    'search_privilege_events': ('privilege', 'sudo/su: command requests, actor/target, working directory; not execution proof', 'Requests are not execution or PID parentage; local agent IP may include IP-less events'),
    'search_account_events': ('account', 'Recorded account/group changes; not current membership or authorization', 'Historical alerts; not live account state'),
    'search_rootkit_evidence': ('rootcheck', 'Kernel/rootcheck/taint logs + available PID snapshots; no live scan or sudo history', 'PID optional; defaults to trigger PID if present; filters snapshot coverage, not all context; no live scan; ip scope-check only'),
    'get_event_details': ('evidence_store', 'Expand a collected event (evidence_id) with raw fields; not new corroboration', 'Collected trigger/observed event only; original must remain in agent/time scope'),
    'search_runbook': ('playbooks', 'Playbook guidance (query), not endpoint history or incident evidence', 'Reference, not incident evidence'),
    'search_knowledge': ('mitre,cve,playbooks', 'MITRE/CVE/playbook guidance (question,corpus,top_k), not incident evidence', 'One corpus: mitre/cve/playbooks; reference, not incident evidence'),
}

# Legacy compatibility view, generated, never independently maintained.
DESCRIPTIONS = {name: f"{capability}. {limits}."
                for name, (_, capability, limits) in CAPABILITIES.items()}


def definitions(allowed_tools=None):
    # Tool schemas are rendered into every planning prompt of a small-context local model.
    # Publish only names, types and descriptions; Pydantic still enforces optionality,
    # length and range limits on every call, so dropping them here loses no safety.
    def compact(schema):
        if isinstance(schema,dict):
            options=schema.get('anyOf')
            if isinstance(options,list):
                concrete=[o for o in options if o.get('type')!='null']
                if len(concrete)==1:
                    schema={**{k:v for k,v in schema.items() if k!='anyOf'},**concrete[0]}
            return {k:compact(v) for k,v in schema.items()
                    if k not in {'title','maxLength','minLength','additionalProperties','minimum','maximum'}
                    and not (k=='default' and v is None)}
        if isinstance(schema,list):
            return [compact(v) for v in schema]
        return schema
    names = (name for name in MODELS if name != 'get_alert') if allowed_tools is None else allowed_tools
    result=[]
    for name in names:
        if name not in MODELS:
            continue
        schema=compact(MODELS[name].model_json_schema())
        properties=schema.setdefault('properties', {})
        if 'ip' in properties:
            properties['ip']['description'] = (
                'Log source IP only, not agent IP; omit for agent scope.' if name=='search_auth_events' else
                'Scope check only; does not filter results, even by agent IP. Omit for agent scope.'
                if name=='search_rootkit_evidence' else
                'Event source/destination IP; agent IP also includes IP-less local sudo/su. Omit for agent scope.'
                if name=='search_privilege_events' else
                'Log source/destination IP, not agent IP; omit for agent scope.')
        if name=='search_file_changes':
            properties['file_path']['description'] = 'Exact syscheck.path; /proc/PID is not a visibility check.'
        elif name=='search_file_access':
            properties['file_path']['description'] = 'Exact audit.file.name in retained audit_watch_read logs.'
        elif name=='search_rootkit_evidence':
            properties['pid']['description'] = 'Optional PID; defaults to alert PID if present. Filters snapshot coverage, not all kernel context.'
        properties.update({
            '_verification_question': {'type':'string', 'description':'Câu hỏi cần xác minh'},
            '_selection_reason': {'type':'string', 'description':'Lý do chọn'},
        })
        result.append({'type':'function','function':{'name':name,'description':DESCRIPTIONS[name], 'parameters':schema}})
    return result


def bounded(value, budget=6000):
    """Preserve structured data and explicitly report omitted content, never cut JSON text."""
    remaining=[budget]; truncated=[False]
    def visit(item, depth=0):
        if remaining[0]<=0 or depth>8:
            truncated[0]=True
            return None
        if isinstance(item,dict):
            out={}
            for key,val in item.items():
                if remaining[0]<=0:
                    truncated[0]=True;break
                key=str(key)
                if len(key)>min(256,remaining[0]):
                    truncated[0]=True;continue
                remaining[0]-=len(key)+4
                out[key]=visit(val,depth+1)
            return out
        if isinstance(item,list):
            out=[]
            for val in item:
                if remaining[0]<=0:
                    truncated[0]=True;break
                out.append(visit(val,depth+1))
            return out
        if isinstance(item,str):
            size=min(len(item),max(0,remaining[0]));remaining[0]-=size
            truncated[0]|=size<len(item)
            return item[:size]
        remaining[0]-=len(str(item))+2
        return item
    result=visit(value)
    return result,truncated[0]


_LISTENER_LINE = re.compile(r'^\s*(tcp6?|udp6?)\s+(.+)$', re.I)
_LOCAL_ENDPOINT = re.compile(r'^(\[[^\]]+\]|[^:\s]+):(\d{1,5})$')
_PROCESS_OWNER = re.compile(r'(?<!\S)(\d+)/([^\s]+)')


def _listener_rows(value):
    """Parse local socket rows only; leave unrecognized source text unclaimed."""
    rows={}
    for line in value.splitlines():
        match=_LISTENER_LINE.match(line)
        if not match:
            continue
        protocol=match.group(1).lower()
        tokens=match.group(2).split()
        endpoint=next((m for token in tokens if (m:=_LOCAL_ENDPOINT.fullmatch(token))
                       and 0<int(m.group(2))<=65535),None)
        if not endpoint:
            continue
        address=endpoint.group(1).strip('[]')
        port=int(endpoint.group(2))
        owner=_PROCESS_OWNER.search(match.group(2))
        row={'protocol':protocol,'address':address,'port':port}
        if owner:
            row.update(pid=int(owner.group(1)),process=owner.group(2))
        rows[(protocol,address,port)]=row
    return rows


def compare_listener_snapshots(full_log,previous_output):
    """Derive snapshot differences from retained alert fields, never from model text."""
    current=_listener_rows(full_log)
    previous=_listener_rows(previous_output)
    if not current and not previous:
        return None
    comparable=bool(full_log.strip() and previous_output.strip() and current and previous)
    added=[current[key] for key in sorted(current.keys()-previous.keys())] if comparable else []
    removed=[previous[key] for key in sorted(previous.keys()-current.keys())] if comparable else []
    return {'source_fields':['raw_event.full_log','raw_event.previous_output'],
            'comparison_complete':comparable,
            'current_listeners':len(current),'previous_listeners':len(previous),
            'added':added[:30],'removed':removed[:30],
            'added_total':len(added),'removed_total':len(removed),
            'changes_omitted':len(added)>30 or len(removed)>30,
            'interpretation':'Snapshot difference only; process intent, authorization and cause are unknown.'}


def kernel_module_observation(record, data, full_log):
    """Extract only recorded Auditd fields for kernel module load/unload rules."""
    if record.get('source')!='wazuh' or str((record.get('rule') or {}).get('id')) not in {'100200','100205'}:
        return None
    audit=data.get('audit') if isinstance(data,dict) else None
    audit=audit if isinstance(audit,dict) else {}
    result={target:audit[source] for source,target in (
        ('id','audit_id'),('syscall','syscall'),('command','command'),('exe','executable'),
        ('success','success'),('exit','exit'),('uid','uid'),('auid','auid'))
        if audit.get(source) not in (None,'')}
    source_stamps=re.findall(r'\bmsg=audit\((\d+(?:\.\d+)?):(\d+)\)',full_log)
    # A combined Auditd line may carry multiple record types. Do not attach a
    # module name from another audit ID to this SYSCALL event.
    if source_stamps and (not result.get('audit_id') or
            {stamp_id for _,stamp_id in source_stamps}=={str(result['audit_id'])}):
        result.setdefault('audit_id',source_stamps[0][1])
        result['audit_epoch']=source_stamps[0][0]
        syscall_name=re.search(r'\bSYSCALL=([A-Za-z_][A-Za-z0-9_]*)\b',full_log)
        if syscall_name:
            result['syscall_name']=syscall_name.group(1)
        module_section=re.search(r'\btype=KERN_MODULE\b(.*?)(?=\btype=[A-Z_]+\b|\Z)',full_log,re.S)
        if module_section:
            module_name=re.search(r'\bname=(?:"([^"\r\n]{1,256})"|([^\s\x1d]{1,256}))',module_section.group(1))
            if module_name:
                result['module_name']=module_name.group(1) or module_name.group(2)
    return result or None


def observation(record):
    """Keep evidence small without reinterpreting packet direction or inventing fields."""
    raw=record.get('raw_event') or {}
    data=raw.get('data') or {};zeek=record.get('zeek_data') or {}
    fields=('ts','uid','id','id.orig_h','id.orig_p','id.resp_h','id.resp_p','proto','service',
            'conn_state','duration','orig_bytes','resp_bytes','orig_pkts','resp_pkts','history','missed_bytes')
    network={k:zeek[k] for k in fields if k in zeek}
    http={k:zeek[k] for k in ('method','host','uri','status_code','status_msg','user_agent',
         'request_body_len','response_body_len','trans_depth') if k in zeek}
    dns={k:zeek[k] for k in ('query','qtype_name','rcode_name','answers','TTLs','rejected') if k in zeek}
    privilege_source=bool(set((record.get('rule') or {}).get('groups') or []) & {'sudo','su'}) or (
        (raw.get('decoder') or {}).get('name') in {'sudo','su'} or
        (raw.get('predecoder') or {}).get('program_name') in {'sudo','su'})
    full_log=str(raw.get('full_log') or '')
    kernel_module=kernel_module_observation(record,data,full_log)
    rootkit_snapshot = record.get('rootkit_snapshot') or {}
    structured,cut=bounded({'zeek_connection':network,'http':http,'dns':dns,'audit':data.get('audit') if isinstance(data.get('audit'),dict) else {},
        'file_change':raw.get('syscheck') or {},
        'privilege':{k:data[k] for k in ('srcuser','dstuser','command','tty','pwd') if k in data} if privilege_source else {},
        'kernel_module_activity':kernel_module or {},
        'rootkit_snapshot': {
            k: rootkit_snapshot.get(k)
            for k in (
               'producer',
               'observed_at',
               'target_pid',
               'finding',
               'boot_id',
               'scan',
               'suspects',
               'modules',
               'interpretation',
            )
            if k in rootkit_snapshot
        },
    })
    previous_output=str(raw.get('previous_output') or data.get('previous_output') or '')
    listener_changes=compare_listener_snapshots(full_log,previous_output)
    return {**{k:record.get(k) for k in ('id','timestamp','received_at','source_product','log_type',
             'agent','rule','src_ip','dst_ip','src_port','dst_port','username','event_id','process','file_path','title',
             'rootkit_evidence_class')},
            'event_time':utc_stamp(record['timestamp']) if record.get('timestamp') else None, 'source':'soc-ai-sqlite',
            'auth_outcome':auth_outcome(record),
            'full_log':full_log[:2000],
            'previous_output':previous_output[:3000],
            **({'listener_changes':listener_changes} if listener_changes else {}),
            'data':json.dumps(raw.get('data') or {},ensure_ascii=False)[:2500],
            **({'rootkit_source_record_ids':record['rootkit_source_record_ids'],
                'rootkit_source_ids_omitted':record.get('rootkit_source_ids_omitted',0)}
               if record.get('rootkit_source_record_ids') else {}),
            **({'rootkit_telemetry_summary':record['rootkit_telemetry_summary']}
               if record.get('rootkit_telemetry_summary') else {}),
            **structured,'summary_truncated':cut or len(full_log)>2000
                or len(previous_output)>3000
                or len(json.dumps(data,ensure_ascii=False))>2500}


def summarize_dns_records(path, agent, domain, since, until, timeout):
    domain=domain.lower().rstrip('.')
    if not domain or len(domain)>253 or any(not part for part in domain.split('.')):
        raise ValueError('A valid exact domain suffix is required')
    since,until=utc_stamp(since),utc_stamp(until)
    if since>=until: raise ValueError('Window must have positive duration')
    deadline=time.monotonic()+timeout
    db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,timeout=.5)
    db.execute('PRAGMA query_only=ON');db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
    count=0;missing=0;names=set();types=Counter();rcodes=Counter();minutes=Counter();fallback=[];lengths=[];first=None;last=None
    first_sample=last_sample=longest_sample=success_sample=error_sample=None
    try:
        rows=db.execute('''SELECT i.event_time,COALESCE(e.payload,z.payload) FROM investigation_event_index i
            JOIN log_index l ON l.id=i.id LEFT JOIN events e ON e.id=i.id LEFT JOIN zeek_logs z ON z.id=i.id
            WHERE i.agent_id=? AND i.event_time>=? AND i.event_time<? AND l.origin='zeek' AND l.log_type='dns'
            ORDER BY i.event_time,i.id''',(agent,since,until))
        scanned=0
        for stamp,payload in rows:
            scanned+=1
            if scanned>100000: return {'status':'unavailable','error':'aggregation_record_limit','detail':'Narrow the window; no partial totals returned.'}
            record=json.loads(payload);z=record.get('zeek_data') or {};q=z.get('query')
            if not isinstance(q,str) or not q.strip(): missing+=1;continue
            q=q.lower().rstrip('.')
            if q!=domain and not q.endswith('.'+domain): continue
            count+=1;names.add(q);lengths.append(len(q));types[str(z.get('qtype_name') or 'unknown')]+=1;rcodes[str(z.get('rcode_name') or 'unknown')]+=1;minutes[stamp[:16]]+=1
            first=first or stamp;last=stamp
            if first_sample is None:first_sample=record
            last_sample=record
            if longest_sample is None or len(q)>longest_sample[0]:longest_sample=(len(q),record)
            response=str(z.get('rcode_name') or '').upper()
            if response=='NOERROR' and success_sample is None:success_sample=record
            if response and response not in ('NOERROR','UNKNOWN') and error_sample is None:error_sample=record
            if len(fallback)<5:fallback.append(record)
    finally: db.close()
    # These are deliberately diverse examples, not a random or representative sample.
    samples=[];sample_ids=set()
    candidates=[first_sample,last_sample,longest_sample[1] if longest_sample else None,error_sample,success_sample,*fallback]
    for record in candidates:
        if record is not None and record['id'] not in sample_ids:
            samples.append(record);sample_ids.add(record['id'])
            if len(samples)==5:break
    seconds=(datetime.fromisoformat(until.replace('Z','+00:00'))-datetime.fromisoformat(since.replace('Z','+00:00'))).total_seconds()
    return {'status':'ok','summary':{'scope':{'agent_id':agent,'domain':domain,'since':since,'until':until,'window_seconds':seconds},
        'matched_records':count,'unique_queries':len(names),'unique_subdomains':sum(q!=domain for q in names),
        'first_event_time':first,'last_event_time':last,'query_types':dict(types),'response_codes':dict(rcodes),
        'counts_by_minute_utc':dict(minutes),'average_query_length':sum(lengths)/len(lengths) if lengths else None,
        'max_query_length':max(lengths) if lengths else None,'records_missing_query_in_scope':missing,
        'timestamp_basis':'normalized event time; half-open window [since, until)',
        'sample_selection':'Up to five distinct records: first, last, longest query, first error and first NOERROR where available; remaining slots use early records. Not a representative sample.',
        'coverage':'Counts are retained records, not unique DNS requests or complete capture; duplicates may exist. Missing query records cannot be attributed to a domain.'},'samples':samples}


def compare_dns_records(path, agent, args, timeout):
    names=('baseline_since','baseline_until','since','until')
    values=[utc_stamp(args[n]) for n in names]
    b0,b1,i0,i1=values
    stamp=lambda v:datetime.fromisoformat(v.replace('Z','+00:00'))
    if not b0<b1<=i0<i1 or (stamp(b1)-stamp(b0))!=(stamp(i1)-stamp(i0)):
        raise ValueError('Baseline must precede incident without overlap; windows must have equal duration')
    before=summarize_dns_records(path,agent,args['domain'],b0,b1,timeout/2)
    if before['status']!='ok':return before
    during=summarize_dns_records(path,agent,args['domain'],i0,i1,timeout/2)
    if during['status']!='ok':return during
    return {'status':'ok','baseline':before['summary'],'incident':during['summary'],
            'samples':during['samples'], 'interpretation':'Comparison of retained records only; missing data and normal variability are not ruled out.'}


def dns_search_match(args):
    """Separate exact-name lookups from related-name lookups using a conservative lexical suffix.

    A parent inferred from four or more labels is only a lexical suffix. For
    shorter names, keep the full query as the suffix unless the caller supplies
    a broader domain explicitly; no public-suffix list is bundled here and a
    suffix is not proof of domain ownership or an authoritative boundary.
    """
    query = (args.get('query') or '').strip().lower().rstrip('.') or None
    suffix_value = args.get('domain_suffix')
    suffix = suffix_value.strip().lower().rstrip('.') if suffix_value is not None else None
    if suffix_value is not None and not suffix:
        raise ValueError('domain_suffix is empty after normalization')
    mode = args.get('query_mode', 'related')
    if mode == 'exact' or not query:
        return {'mode': mode, 'requested_query': query, 'exact_query': query,
                'domain_suffix': suffix, 'suffix_source': 'requested' if suffix else None}
    if suffix:
        if query != suffix and not query.endswith('.' + suffix):
            raise ValueError('query must belong to domain_suffix in related mode')
        source = 'requested'
    else:
        labels = query.split('.')
        if (len(labels) >= 4 and len(query) <= 253 and
                all(re.fullmatch(r'[a-z0-9_-]{1,63}', label) for label in labels)):
            suffix = '.'.join(labels[1:])
            source = 'inferred_parent'
        else:
            suffix = query
            source = 'full_query'
    return {'mode': mode, 'requested_query': query, 'exact_query': None,
            'domain_suffix': suffix, 'suffix_source': source}


def dns_scope_interpretation(match):
    query, suffix, source = match['requested_query'], match['domain_suffix'], match['suffix_source']
    if match['mode'] == 'exact' and query:
        return f'Tìm chính xác tên truy vấn {query}.'
    if source == 'inferred_parent':
        return (f'Từ tên {query}, tìm hậu tố {suffix} và các subdomain. '
                'Hậu tố được suy ra từ tên; không xác nhận miền sở hữu hay cùng một hoạt động.')
    if source == 'full_query':
        return (f'Tìm {suffix} và các subdomain của tên này; không tự suy ra miền cha. '
                'Có thể chỉ định domain_suffix để tìm rộng hơn.')
    if suffix:
        return (f'Tìm {suffix} và các subdomain theo phạm vi đã yêu cầu; '
                'các bản ghi không mặc nhiên có cùng chủ sở hữu hay nguyên nhân.')
    return None


class LocalTools:
    def __init__(self, event_store, audit, incident_id, alert, seconds=15, retrieve=None,
                 allowed_tools=None):
        self.store, self.audit, self.incident_id, self.alert = event_store,audit,incident_id,alert
        self.seconds, self.retrieve = seconds,retrieve
        self.allowed_tools = set(MODELS if allowed_tools is None else allowed_tools)
        self.agent=str((alert.get('agent') or {}).get('id') or '')
        anchor=datetime.fromisoformat(alert['timestamp'].replace('Z','+00:00'))
        self.since=utc_stamp((anchor-timedelta(minutes=15)).isoformat())
        self.until=utc_stamp((anchor+timedelta(minutes=15)).isoformat())
        self.ips={str(x) for x in (alert.get('src_ip'),alert.get('dst_ip'),(alert.get('agent') or {}).get('ip')) if x}

    def normalized_args(self, name, arguments):
        """Canonical query identity, including defaults and the effective incident scope."""
        args = MODELS[name].model_validate(arguments).model_dump()
        if name in {'get_alert', 'get_event_details', 'search_runbook'}:
            return args
        for key in ('since', 'until', 'baseline_since', 'baseline_until'):
            if key in args and args[key] is not None:
                args[key] = utc_stamp(args[key])
        if name == 'summarize_zeek_flows':
            for key in ('src_ip', 'dst_ip'):
                args[key] = str(ipaddress.ip_address(args[key]))
        if 'agent_id' in args:
            # Preserve an invalid requested agent so scope validation still rejects it.
            args['agent_id'] = self.agent if args['agent_id'] is None else args['agent_id']
            if args['agent_id'] == str((self.alert.get('agent') or {}).get('ip') or ''):
                # The alert gives an unambiguous mapping from its agent IP to agent ID.
                args['agent_id'] = self.agent
            args['since'] = args['since'] or self.since
            args['until'] = args['until'] or self.until
        for key in ('host', 'query', 'method', 'rcode_name', 'qtype_name', 'domain_suffix', 'domain'):
            if args.get(key) is not None:
                args[key] = args[key].lower().rstrip('.') if key in {'query', 'domain', 'domain_suffix'} else args[key].lower()
        return args

    def scoped_ips(self):
        """IPs observed for this agent and incident; never infer them from prose."""
        ips=set(self.ips)
        for item in self.audit.evidence(self.incident_id):
            if item.get('evidence_type') not in {'trigger','observed'}:
                continue
            data=item.get('data') or {}
            agent=data.get('agent') or {}
            if str(agent.get('id') or '')!=self.agent:
                continue
            stamp=item.get('event_time')
            if not stamp or not self.since<=stamp<=self.until:
                continue
            conn=data.get('zeek_connection') or {}
            endpoints=conn.get('id') or {}
            for value in (data.get('src_ip'),data.get('dst_ip'),conn.get('id.orig_h'),
                          conn.get('id.resp_h'),endpoints.get('orig_h'),endpoints.get('resp_h')):
                if isinstance(value,str):
                    try: ips.add(str(ipaddress.ip_address(value)))
                    except ValueError: pass
        return ips

    def envelope(self, status, **kwargs):
        return {'status':status,'items':[], 'scope':{'agent_id':self.agent,'since':self.since,'until':self.until},
                'coverage':'Only events actually retained in SOC SQLite; absence is not proof of safety. Empty results cannot establish whether collection is configured.', **kwargs}

    def validate_event_scope(self, args):
        if args['agent_id'] not in (None,self.agent):
            raise ValueError('agent_id outside incident scope')
        if args['ip'] is not None and args['ip'] not in self.scoped_ips():
            raise ValueError('IP not present in alert or collected incident evidence')
        since=utc_stamp(args['since']) if args['since'] else self.since
        until=utc_stamp(args['until']) if args['until'] else self.until
        if since<self.since or until>self.until or since>until:
            raise ValueError('time window outside incident scope')
        return since,until

    def execute(self, name, arguments, timeout=None):
        if name not in MODELS or name not in self.allowed_tools:
            return self.envelope('error',error='tool_not_allowed')
        try:
            args=MODELS[name].model_validate(arguments).model_dump()
            if name=='get_alert':
                if args['alert_id']!=self.alert['id']:
                    raise ValueError('alert outside incident scope')
                return self.collect(name,args,[self.alert],False,'trigger')
            if name=='search_runbook':
                return self.runbook(args,min(timeout or self.seconds,self.seconds))
            if not self.agent:
                return self.envelope('unavailable',error='agent identity missing')
            if name in {'summarize_dns_activity','compare_dns_baseline'}:
                return self.dns_aggregate(name,args,min(timeout or self.seconds,self.seconds))
            if name=='summarize_zeek_flows':
                return self.summarize_flows(args,min(timeout or self.seconds,self.seconds))
            if name=='get_event_details':
                return self.event_details(args,min(timeout or self.seconds,self.seconds))
            since,until=self.validate_event_scope(args)
            args.update(agent_id=self.agent,since=since,until=until)
            if name == 'search_rootkit_evidence':
                return self.rootkit_evidence(args, min(timeout or self.seconds, self.seconds,),)
            dns_match = dns_search_match(args) if name == 'search_zeek_dns' else None
            deadline=time.monotonic()+min(timeout or self.seconds,self.seconds)
            agent_ip_filter=False
            if name=='search_privilege_events' and args.get('ip'):
                try:
                    agent_ip_filter=(ipaddress.ip_address(args['ip']) ==
                                     ipaddress.ip_address(str((self.alert.get('agent') or {}).get('ip') or '')))
                except ValueError:
                    pass
            # mode=ro and query_only enforce the read-only boundary independently of tool arguments.
            db=sqlite3.connect(Path(self.store.path).resolve().as_uri()+'?mode=ro',uri=True,timeout=.5)
            try:
                db.execute('PRAGMA query_only=ON')
                db.set_progress_handler(lambda: int(time.monotonic()>deadline),1000)
                where=['i.agent_id=?','i.event_time>=?','i.event_time<=?']
                params=[self.agent,since,until]
                payload='COALESCE(e.payload,z.payload)'
                def field(path):
                    # Paths are constants defined by the tool, never supplied SQL.
                    return "json_extract("+payload+", '$."+path+"')"
                if name=='search_auth_events':
                    where.append("i.category='auth'")
                elif name in {'search_zeek_connections','search_zeek_http','search_zeek_dns'}:
                    kind={'search_zeek_connections':'conn','search_zeek_http':'http','search_zeek_dns':'dns'}[name]
                    where.extend(["i.category='network'","l.origin='zeek'","l.log_type=?"])
                    params.append(kind)
                elif name=='search_file_changes':
                    where.extend(["i.category!='network'",field('raw_event.syscheck.path')+' IS NOT NULL'])
                elif name in {'search_process_events','search_file_access'}:
                    group='audit_command' if name=='search_process_events' else 'audit_watch_read'
                    where.extend(["i.category!='network'", "EXISTS (SELECT 1 FROM json_each("+payload+", '$.rule.groups') WHERE value=?)"])
                    params.append(group)
                elif name=='search_privilege_events':
                    where.extend(["i.category!='network'",'('+field('raw_event.decoder.name')+" IN ('sudo','su') OR "+
                        field('raw_event.predecoder.program_name')+" IN ('sudo','su') OR EXISTS (SELECT 1 FROM json_each("+
                        payload+", '$.rule.groups') WHERE value IN ('sudo','su')))"])
                elif name=='search_account_events':
                    where.extend(["l.kind='alert'",
                        "(CAST("+field('rule.id')+" AS TEXT) IN ('5901','101200','101201','101202') OR EXISTS (SELECT 1 FROM json_each("+
                        payload+", '$.rule.groups') WHERE value IN ('account_management','privilege_escalation')))"])
                else:
                    where.append("l.kind='alert'")
                if args['ip']:
                    if name=='search_auth_events':
                        where.append('i.src_ip=?'); params.append(args['ip'])
                    elif agent_ip_filter:
                        # A local sudo event belongs to this Agent even when no
                        # network endpoints were present in the source log.
                        where.append('(i.src_ip=? OR i.dst_ip=? OR (i.src_ip IS NULL AND i.dst_ip IS NULL))')
                        params.extend([args['ip'],args['ip']])
                    else:
                        where.append('(i.src_ip=? OR i.dst_ip=?)'); params.extend([args['ip'],args['ip']])
                if args.get('username'):
                    where.append('i.username=?');params.append(args['username'])
                if args.get('account'):
                    where.append("(instr(LOWER(COALESCE("+field('raw_event.full_log')+",'')),?)>0 OR LOWER(COALESCE(i.username,''))=?)")
                    account=args['account'].lower()
                    params.extend([account,account])
                if args.get('group'):
                    where.append("instr(LOWER(COALESCE("+field('raw_event.full_log')+",'')),?)>0")
                    params.append(args['group'].lower())
                exact_fields={'uid':'zeek_data.uid','file_path':('raw_event.data.audit.file.name' if name=='search_file_access' else 'raw_event.syscheck.path'),
                    'actor_user':'raw_event.data.srcuser','target_user':'raw_event.data.dstuser'}
                for arg,path in exact_fields.items():
                    if args.get(arg) is not None:
                        where.append(field(path)+'=?');params.append(args[arg])
                suffix=dns_match['domain_suffix'] if dns_match is not None else args.get('domain_suffix')
                if suffix is not None:
                    suffix=suffix.lower().rstrip('.')
                    q="RTRIM(LOWER("+field('zeek_data.query')+"),'.')"
                    where.append('('+q+'=? OR substr('+q+',-?)=?)');params.extend([suffix,len(suffix)+1,'.'+suffix])
                if args.get('qtype_name') is not None:
                    where.append('UPPER('+field('zeek_data.qtype_name')+')=UPPER(?)');params.append(args['qtype_name'])
                for arg in ('host','query','method','rcode_name'):
                    value=(dns_match['exact_query'] if arg=='query' and dns_match is not None else args.get(arg))
                    if value is not None:
                        column='LOWER('+field('zeek_data.'+arg)+')'
                        if arg=='query':
                            column="RTRIM("+column+",'.')"
                            value=value.rstrip('.')
                        where.append(column+'=LOWER(?)');params.append(value)
                if args.get('uri_contains') is not None:
                    where.append('instr('+field('zeek_data.uri')+',?)>0');params.append(args['uri_contains'])
                if args.get('status_code') is not None:
                    where.append('CAST('+field('zeek_data.status_code')+' AS INTEGER)=?');params.append(args['status_code'])
                auth_summary=None
                if name=='search_auth_events':
                    # Count attempts only when the source record identifies one protocol-level outcome.
                    groups=db.execute("""SELECT i.agent_id,i.username,i.src_ip,
                        COALESCE(SUM(f.attempt_outcome='failure'),0),
                        COALESCE(SUM(f.attempt_outcome='success'),0),
                        COALESCE(SUM(f.outcome='unknown'),0),
                        COALESCE(SUM(f.outcome='failure'),0),
                        COALESCE(SUM(f.outcome='success'),0),
                        COALESCE(SUM(f.outcome='failure' AND f.attempt_outcome IS NULL),0),
                        COALESCE(SUM(f.outcome='success' AND f.attempt_outcome IS NULL),0),
                        MIN(CASE WHEN f.attempt_outcome='failure' THEN i.event_time END),
                        MAX(CASE WHEN f.attempt_outcome='success' THEN i.event_time END)
                        FROM investigation_event_index i JOIN authentication_facts f ON f.id=i.id
                        WHERE """+' AND '.join(where)+' GROUP BY i.agent_id,i.username,i.src_ip ORDER BY i.agent_id,i.username,i.src_ip LIMIT 101',params).fetchall()
                    buckets={}
                    for (agent,user,ip,failed,success,unknown,failed_records,success_records,
                         unclassified_failures,unclassified_successes,first,last) in groups[:100]:
                        buckets[(agent,user,ip)]={'agent_id':agent,'username':user,'source_ip':ip,
                            'failure_count':failed,'success_count':success,'unknown_count':unknown,
                            'failure_record_count':failed_records,'success_record_count':success_records,
                            'unclassified_failure_record_count':unclassified_failures,
                            'unclassified_success_record_count':unclassified_successes,
                            'first_failure':first,'last_success':last}
                    for bucket in buckets.values():
                        bucket['failure_before_success']=bool(bucket['username'] and bucket['source_ip'] and
                            bucket['first_failure'] and bucket['last_success'] and bucket['first_failure']<bucket['last_success'])
                    auth_summary={'scope':{'agent_id':self.agent,'since':since,'until':until,
                                           'source_ip':args.get('ip'),'username':args.get('username')},
                        'groups':list(buckets.values()),'groups_truncated':len(groups)>100,
                        'count_unit':'Confirmed protocol-level authentication attempts; related records are counted separately.',
                        'counts_scope':'Exact for included agent/user/source-IP groups in retained data; not collection completeness.',
                        'interpretation':'Attempt totals include only explicit sshd auth-result lines and Windows 4624/4625 events. PAM and aggregate failure alerts remain evidence records but are not added as attempts. Failure followed by success does not establish unauthorized access or compromise.'}
                source=''' FROM investigation_event_index i
                    JOIN log_index l ON l.id=i.id LEFT JOIN events e ON e.id=i.id
                    LEFT JOIN zeek_logs z ON z.id=i.id WHERE '''+' AND '.join(where)
                total=db.execute('SELECT COUNT(*)'+source,params).fetchone()[0]
                rows=db.execute('SELECT '+payload+source+
                    ' ORDER BY i.event_time,i.id LIMIT ?',params+[args['limit']+1]).fetchall()
            finally:
                db.close()
            result=self.collect(name,args,[json.loads(r[0]) for r in rows[:args['limit']]],len(rows)>args['limit'])
            if auth_summary is not None:
                result['authentication_summary']=auth_summary
                import hashlib
                source_id='auth-aggregate-'+hashlib.sha256(json.dumps(auth_summary['scope'],sort_keys=True).encode()).hexdigest()
                result['aggregate_evidence_id']=self.audit.add_evidence(
                    self.incident_id,source_id,'aggregate',
                    {'source':'derived-soc-sqlite','event_time':until,'authentication_summary':auth_summary},name,args)
            result.update(total_matched=total,returned_count=len(result['items']),
                count_unit='Retained records matching this query; not unique sessions or proof of collection completeness.')
            ip_coverage = ('ip filters event src_ip/dst_ip, not agent.ip; rows without these IPs are excluded.'
                           if args['ip'] else 'No event-IP filter; agent/time scope applies.')
            if agent_ip_filter:
                result['scope_interpretation']=('IP là địa chỉ của Agent trong cảnh báo. Bao gồm log sudo/su cục bộ '
                    'của Agent không có trường IP nguồn hoặc đích; không suy ra IP đã xuất hiện trong log đó.')
                ip_coverage=result['scope_interpretation']
            if name=='search_process_events':
                result['coverage']=('Retained Wazuh audit_command events for this agent/window only; '
                    'not live processes or /proc visibility. '+ip_coverage+
                    ' Empty does not prove process absence or collection completeness.')
                if total==0:
                    result['detail']=('No retained audit_command event matched this query. '
                        'This does not establish that the process did not run or that its activity was malicious.')
            elif name=='search_file_changes':
                result['coverage']=('Retained FIM syscheck.path for this agent/window only; '
                    'file_path is exact, not /proc visibility. '+ip_coverage+
                    ' Empty does not prove absence.')
            elif args['ip']:
                result['coverage'] += (' ip filters event src_ip only, not agent.ip.'
                    if name=='search_auth_events' else ' '+ip_coverage)
            if dns_match is not None:
                result['dns_match'] = dns_match
                interpretation = dns_scope_interpretation(dns_match)
                if interpretation:
                    result['scope_interpretation'] = interpretation
            return result
        except (ValueError,TypeError) as exc:
            return self.envelope('error',error='invalid_scope_or_arguments',detail=str(exc)[:500])
        except sqlite3.Error as exc:
            return self.envelope('error',error='local_query_failed',detail=str(exc)[:300])
        except Exception as exc:
            return self.envelope('error',error='tool_failed',detail=type(exc).__name__)
    def rootkit_evidence(self, args, timeout):
        from agents.rootkit_evidence import search

        # Authorized agent/time scope is sufficient; trigger classification is not an execution gate.
        query = search(
            db_path=self.store.path,
            agent_id=self.agent,
            since=args['since'],
            until=args['until'],
            alert=self.alert,
            pid=args.get('pid'),
            limit=args['limit'],
            timeout=timeout,
        )
        result = self.collect(
            'search_rootkit_evidence',
            args,
            query['records'],
            query['truncated'],
        )
        result['status'] = 'truncated' if query['truncated'] else query['status']

        for key, value in query.items():
            if key not in {'records', 'status', 'truncated'}:
                result[key] = value
        result['returned_count'] = len(result['items'])
        return result

    def dns_aggregate(self,name,args,timeout):
        for key in ('since','until','baseline_since','baseline_until'):
            if key in args:
                args[key]=utc_stamp(args[key])
                if args[key]<self.since or args[key]>self.until:
                    raise ValueError('time window outside incident scope')
        result=(summarize_dns_records(self.store.path,self.agent,args['domain'],args['since'],args['until'],timeout)
                if name=='summarize_dns_activity' else compare_dns_records(self.store.path,self.agent,args,timeout))
        if result['status']!='ok':return self.envelope(**result)
        samples=self.collect(name,args,result.pop('samples'),False)
        import hashlib
        source_id='aggregate-'+hashlib.sha256(json.dumps([name,self.agent,args],sort_keys=True).encode()).hexdigest()
        summary=result.get('summary') or {'baseline':result['baseline'],'incident':result['incident'],'interpretation':result['interpretation']}
        payload={'source':'derived-soc-sqlite','event_time':args['until'],'dns_summary':summary}
        eid=self.audit.add_evidence(self.incident_id,source_id,'aggregate',payload,name,args)
        return self.envelope('ok',items=samples['items'],summary=summary,aggregate_evidence_id=eid,query=args)

    def validate_flow_scope(self, args):
        approved = set()
        for value in self.scoped_ips():
            try:
                approved.add(str(ipaddress.ip_address(value)))
            except ValueError:
                continue
        for key in ('src_ip', 'dst_ip'):
            if str(ipaddress.ip_address(args[key])) not in approved:
                raise ValueError('Endpoint IP outside authorized incident observations')
        return approved

    def summarize_flows(self,args,timeout):
        from agents.zeek_flow_summary import summarize
        result=summarize(self.store.path,self.agent,self.alert,args,self.since,self.until,timeout,
                         allowed_ips=self.validate_flow_scope(args))
        if result['status']!='ok':
            return self.envelope(**result)
        samples=self.collect('summarize_zeek_flows',args,result.pop('samples'),False)
        import hashlib
        source_id='aggregate-'+hashlib.sha256(json.dumps([self.agent,args],sort_keys=True).encode()).hexdigest()
        payload={'source':'derived-soc-sqlite','event_time':args['until'],'flow_summary':result['summary']}
        eid=self.audit.add_evidence(self.incident_id,source_id,'aggregate',payload,'summarize_zeek_flows',args)
        return self.envelope('ok',items=samples['items'],summary=result['summary'],aggregate_evidence_id=eid,query=args)

    def event_details(self,args,timeout):
        dossier=self.audit.evidence(self.incident_id)
        evidence=next((e for e in dossier
                       if e['evidence_id']==args['evidence_id'] and e['evidence_type'] in {'trigger','observed'}),None)
        if evidence is None:
            raise ValueError('evidence ID is not a collected event in this investigation')
        # The event ID and SQL agent/time predicates enforce scope, not trigger type.
        deadline=time.monotonic()+timeout
        db=sqlite3.connect(Path(self.store.path).resolve().as_uri()+'?mode=ro',uri=True,timeout=.5)
        try:
            db.execute('PRAGMA query_only=ON')
            db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
            row=db.execute('''SELECT COALESCE(e.payload,z.payload) FROM investigation_event_index i
                LEFT JOIN events e ON e.id=i.id LEFT JOIN zeek_logs z ON z.id=i.id
                WHERE i.id=? AND i.agent_id=? AND i.event_time>=? AND i.event_time<=?''',
                (evidence['source_record_id'],self.agent,self.since,self.until)).fetchone()
        finally:
            db.close()
        if row is None:
            return self.envelope('unavailable',error='collected_event_no_longer_retained_or_outside_scope')
        record=json.loads(row[0]);detail,cut=bounded(record.get('raw_event') or {},budget=10000)
        evidence['data'].update(event_details=detail,details_requested=True,details_truncated=cut)
        # Enrich the same evidence identity. A repeated read is not independent corroboration.
        with self.audit.connect() as audit_db:
            audit_db.execute('UPDATE evidence SET payload=? WHERE incident_id=? AND id=?',
                (json.dumps(evidence,ensure_ascii=False),self.incident_id,evidence['evidence_id']))
        return self.envelope('truncated' if cut else 'ok',items=[{
            'evidence_id':evidence['evidence_id'],'evidence_type':evidence['evidence_type'],
            **evidence['data']}],truncated=cut,query=args)

    def collect(self,name,args,records,truncated,kind='observed'):
        items=[]
        for record in records:
            payload=observation(record)
            # The trigger retains one identity even when returned by a related-alert search.
            evidence_kind='trigger' if record['id']==self.alert['id'] else kind
            evidence_id=self.audit.add_evidence(self.incident_id,record['id'],evidence_kind,payload,name,args)
            items.append({'evidence_id':evidence_id,'evidence_type':evidence_kind,**payload})
        return self.envelope('truncated' if truncated else 'ok' if items else 'empty',items=items,
                             truncated=truncated,query=args)

    def runbook(self,args,timeout):
        global _rag_pending
        if self.retrieve is None:
            def retrieve(query):
                from rag.query import smart_retrieve
                return smart_retrieve(query,top_k=3,doc_type='playbooks')
        else:
            retrieve=self.retrieve
        if _rag_pending is not None and not _rag_pending.done():
            return self.envelope('unavailable',error='local_retrieval_busy')
        _rag_pending=_rag_pool.submit(retrieve,args['query'])
        try:
            result=_rag_pending.result(timeout=timeout)
        except FutureTimeout:
            return self.envelope('unavailable',error='retrieval_timeout')
        except Exception as exc:
            return self.envelope('unavailable',error='knowledge_source_unavailable',detail=type(exc).__name__)
        if result.get('error'):
            return self.envelope('unavailable',error='knowledge_source_unavailable',detail=str(result['error'])[:300])
        items=[]
        for index,text in enumerate(result.get('documents') or []):
            metadata=(result.get('metadatas') or [{}]*3)[index]
            source_id=str((result.get('ids') or [str(i) for i in range(3)])[index])
            payload={'source':'local-knowledge-base','text':str(text)[:1800],'metadata':metadata}
            eid=self.audit.add_evidence(self.incident_id,source_id,'guidance',payload,'search_runbook',args)
            items.append({'evidence_id':eid,'evidence_type':'guidance',**payload})
        return self.envelope('ok' if items else 'empty',items=items,guidance_only=True)
