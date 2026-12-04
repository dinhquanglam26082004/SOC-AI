"""Replay a public syslog-style dataset through the real Wazuh rules (logtest).

The Manager's own decoders and rules decide which lines become alerts; this
script never invents a rule match. Output is a Phase 8 manifest + JSONL that
evaluation/run_phase8.py runs against isolated temporary databases.

Example (Loghub OpenSSH, SSH brute-force):
    python scripts/import_log_dataset.py \
        --input data/datasets/raw/loghub-openssh/OpenSSH_2k.log \
        --output data/datasets/ssh_bruteforce --case-id loghub_ssh_bruteforce \
        --scenario "SSH Brute-force" --trigger-ip 183.62.140.253 \
        --trigger-rule 5712 --trigger-rule 5763 --trigger-rule 5720 \
        --expected-verdict malicious --ground-truth "..."

Nothing is sent to the live SOC-AI pipeline: logtest only evaluates rules.
"""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

SYSLOG = re.compile(r'^(?P<stamp>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) (?P<rest>.*)$')

# Runs inside the Manager container with its bundled Python. One logtest
# session token is reused so frequency rules (brute-force) keep their state.
LOGTEST_CLIENT = r'''
import json, socket, struct, sys
def ask(payload):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("/var/ossec/queue/sockets/logtest")
    body = json.dumps(payload).encode()
    s.sendall(struct.pack("<I", len(body)) + body)
    def read(n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk: raise RuntimeError("logtest closed the connection")
            buf += chunk
        return buf
    size = struct.unpack("<I", read(4))[0]
    reply = json.loads(read(size))
    s.close()
    return reply
token = None
location = sys.argv[1]
for line in sys.stdin:
    line = line.rstrip("\n")
    params = {"event": line, "log_format": "syslog", "location": location}
    if token: params["token"] = token
    reply = ask({"version": 1, "origin": {"name": "soc-ai-dataset", "module": "import"},
                 "command": "log_processing", "parameters": params})
    if reply.get("error"):
        print(json.dumps({"error": reply}), flush=True); continue
    data = reply["data"]
    token = data.get("token") or token
    print(json.dumps({"alert": bool(data.get("alert")), "output": data.get("output") or {}}), flush=True)
'''


def parse_lines(path, year):
    rows = []
    for number, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
        match = SYSLOG.match(line)
        if not match:
            continue  # Multi-line or malformed records are skipped, not guessed.
        stamp = datetime.strptime(f"{year} {match['stamp']}", '%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc)
        rows.append({'line': number, 'time': stamp, 'host': match['host'], 'rest': match['rest']})
    if not rows:
        raise SystemExit('No syslog lines recognised in the input')
    return rows


def shift_and_rewrite(rows, end_at, host, ip_map):
    # Keep every inter-event gap; move the whole dataset so it ends at end_at.
    offset = end_at - rows[-1]['time']
    for row in rows:
        row['time'] = row['time'] + offset
        rest = row['rest']
        for old, new in ip_map.items():
            rest = re.sub(r'(?<![\d.])' + re.escape(old) + r'(?![\d.])', new, rest)
        row['log'] = f"{row['time'].strftime('%b')} {row['time'].day:>2} {row['time'].strftime('%H:%M:%S')} {host} {rest}"
    return offset


def run_logtest(rows, location, service):
    command = ['docker', 'compose', 'exec', '-T', service,
               '/var/ossec/framework/python/bin/python3', '-c', LOGTEST_CLIENT, location]
    stdin = '\n'.join(r['log'] for r in rows) + '\n'
    done = subprocess.run(command, input=stdin, capture_output=True, text=True, encoding='utf-8', check=False)
    if done.returncode:
        raise SystemExit('logtest failed: ' + done.stderr.strip()[-2000:])
    replies = [json.loads(x) for x in done.stdout.splitlines() if x.strip()]
    if len(replies) != len(rows):
        raise SystemExit(f'logtest returned {len(replies)} results for {len(rows)} lines')
    return replies


def to_wazuh_event(row, reply, agent, manager_name, location):
    out = reply['output']
    event = {k: out[k] for k in ('rule', 'decoder', 'predecoder', 'data') if out.get(k)}
    if not reply['alert']:
        event.pop('rule', None)  # Below alert level: retained as collected telemetry only.
        event['_soc_stream'] = 'archives'
    # Event time is the (shifted) log time; logtest stamps processing time instead.
    event['timestamp'] = row['time'].isoformat(timespec='milliseconds')
    event['id'] = 'dataset-' + sha256(f"{row['line']}\x00{row['log']}".encode()).hexdigest()[:24]
    event.update(agent=dict(agent), manager={'name': manager_name}, location=location,
                 full_log=row['log'], dataset_line=row['line'])
    return event


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True, help='Directory for events.jsonl and manifest.json')
    p.add_argument('--case-id', required=True)
    p.add_argument('--scenario', required=True)
    p.add_argument('--year', type=int, default=2017, help='Year of the source log (syslog omits it)')
    p.add_argument('--end-at', help='ISO time the last line is moved to (default: now, UTC)')
    p.add_argument('--host', default='dataset-ssh-victim', help='Hostname written into replayed lines')
    p.add_argument('--agent-id', default='900')
    p.add_argument('--manager-name', default='wazuh-manager')
    p.add_argument('--location', default='/var/log/auth.log')
    p.add_argument('--map-ip', action='append', default=[], metavar='OLD=NEW')
    p.add_argument('--trigger-ip', help='First alert whose srcip equals this (after mapping) becomes the trigger')
    p.add_argument('--trigger-rule', action='append', default=[], help='Preferred trigger rule IDs, in order')
    p.add_argument('--expected-verdict', choices=['malicious', 'benign', 'inconclusive'])
    p.add_argument('--expected-tool')
    p.add_argument('--ground-truth', default='')
    p.add_argument('--service', default='wazuh-manager', help='docker compose service running the Manager')
    args = p.parse_args(argv)

    ip_map = dict(x.split('=', 1) for x in args.map_ip)
    end_at = datetime.fromisoformat(args.end_at) if args.end_at else datetime.now(timezone.utc).replace(microsecond=0)
    if end_at.tzinfo is None:
        p.error('--end-at must include a timezone')
    rows = parse_lines(args.input, args.year)
    offset = shift_and_rewrite(rows, end_at, args.host, ip_map)
    replies = run_logtest(rows, args.location, args.service)
    errors = [r for r in replies if 'error' in r]
    if errors:
        raise SystemExit(f'{len(errors)} logtest errors, first: {errors[0]}')
    agent = {'id': args.agent_id, 'name': args.host}
    events = [to_wazuh_event(r, x, agent, args.manager_name, args.location) for r, x in zip(rows, replies)]

    alerts = [(i, e) for i, e in enumerate(events) if '_soc_stream' not in e]
    trigger = None
    for rule in args.trigger_rule or [None]:
        for i, e in alerts:
            if (rule is None or e['rule']['id'] == rule) and (
                    not args.trigger_ip or (e.get('data') or {}).get('srcip') == args.trigger_ip):
                trigger = i
                break
        if trigger is not None:
            break
    if trigger is None:
        raise SystemExit('No alert matched the trigger criteria; inspect rule_counts below and adjust')

    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / 'events.jsonl').open('w', encoding='utf-8', newline='\n') as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + '\n')
    case = {'id': args.case_id, 'scenario': args.scenario, 'dataset': f'replay:{args.input.name}',
            'events_file': 'events.jsonl', 'trigger_index': trigger,
            'expected_verdict': args.expected_verdict, 'expected_tool': args.expected_tool,
            'ground_truth_basis': args.ground_truth, 'required_event_indexes': []}
    (args.output / 'manifest.json').write_text(json.dumps({'cases': [case]}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    counts = {}
    for _, e in alerts:
        key = f"{e['rule']['id']} L{e['rule']['level']} {e['rule'].get('description', '')}"
        counts[key] = counts.get(key, 0) + 1
    print(json.dumps({'lines': len(rows), 'alerts': len(alerts), 'telemetry': len(events) - len(alerts),
                      'time_offset': str(offset), 'window': [events[0]['timestamp'], events[-1]['timestamp']],
                      'trigger_index': trigger, 'trigger_rule': events[trigger]['rule'],
                      'trigger_log': events[trigger]['full_log'],
                      'rule_counts': dict(sorted(counts.items(), key=lambda kv: -kv[1]))},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    sys.exit(main())
