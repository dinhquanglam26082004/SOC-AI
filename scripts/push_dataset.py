"""Push a replayed dataset case (from import_log_dataset.py) into the running SOC-AI app.

Events go through the same authenticated POST /wazuh intake the forwarder uses,
so they appear in Logs/Alerts like live telemetry. Automatic AI is paused while
the burst is delivered (otherwise every replayed alert would queue a job); the
previous pause state is restored, then only the case trigger is queued.

    python scripts/push_dataset.py --manifest data/datasets/ssh_bruteforce/manifest.json

Token: WAZUH_WEBHOOK_TOKEN from the environment or the project .env (never printed).
Note: while AI is paused, live lab alerts that arrive are stored but not auto-queued.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent


def env_token():
    token = os.getenv('WAZUH_WEBHOOK_TOKEN', '').strip()
    if not token and (ROOT / '.env').exists():
        for line in (ROOT / '.env').read_text(encoding='utf-8-sig').splitlines():
            if line.startswith('WAZUH_WEBHOOK_TOKEN='):
                token = line.split('=', 1)[1].strip().strip('"\'')
    if not token:
        raise SystemExit('WAZUH_WEBHOOK_TOKEN not found in environment or .env')
    return token


def call(base, method, path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={'Content-Type': 'application/json', **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            return res.status, json.loads(res.read() or b'null')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors='replace')[:300]


def set_paused(base, paused):
    # Same local-UI guard the dashboard button satisfies (same-origin + action header).
    status, body = call(base, 'POST', '/api/ai-control', {'paused': paused},
                        {'Origin': base, 'X-SOC-Action': 'ai-control'})
    if status != 200:
        raise SystemExit(f'Could not set AI pause={paused}: {status} {body}')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--case', help='Case id (default: first case)')
    p.add_argument('--base-url', default='http://127.0.0.1:8100',
                   help='Use 127.0.0.1: on Windows "localhost" tries IPv6 first (~2 s per request)')
    p.add_argument('--resume-ai', action='store_true', help='Leave automatic AI running afterwards regardless of prior state')
    p.add_argument('--no-investigate', action='store_true', help='Only ingest; do not queue the trigger')
    args = p.parse_args(argv)
    base = args.base_url.rstrip('/')

    manifest = json.loads(args.manifest.read_text(encoding='utf-8-sig'))
    case = next((c for c in manifest['cases'] if not args.case or c['id'] == args.case), None)
    if case is None:
        raise SystemExit('Case not found in manifest')
    lines = (args.manifest.parent / case['events_file']).read_text(encoding='utf-8').splitlines()
    events = [json.loads(x) for x in lines if x.strip()]
    token = env_token()

    status, sources = call(base, 'GET', '/api/sources/status')
    if status != 200:
        raise SystemExit(f'SOC-AI not reachable at {base}: {status}')
    was_paused = bool(sources.get('ai_paused')) and not args.resume_ai
    set_paused(base, True)
    stored = duplicates = filtered = 0
    failures = []
    trigger_id = None
    try:
        for i, event in enumerate(events):
            status, body = call(base, 'POST', '/wazuh', event, {'X-Webhook-Token': token})
            if status != 202:
                failures.append((i, status, body))
                continue
            if body.get('filtered'):
                filtered += 1
            elif body.get('duplicate'):
                duplicates += 1
            else:
                stored += 1
            if i == case['trigger_index']:
                trigger_id = body.get('id')
    finally:
        set_paused(base, was_paused)

    result = {'case': case['id'], 'sent': len(events), 'stored': stored, 'duplicates': duplicates,
              'filtered_by_intake_policy': filtered, 'failed': len(failures), 'trigger_alert_id': trigger_id,
              'ai_paused_restored_to': was_paused}
    if failures:
        result['first_failures'] = failures[:3]
    if trigger_id and not args.no_investigate:
        status, body = call(base, 'POST', f'/api/alerts/{trigger_id}/investigate')
        result['investigation_queued'] = status == 202 and bool(isinstance(body, dict) and body.get('queued'))
        if status != 202:
            result['investigation_error'] = f'{status} {body}'
        if was_paused:
            result['note'] = 'AI was paused before the push; resume it in the dashboard to run the investigation.'
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
