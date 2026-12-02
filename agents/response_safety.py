"""Safety checks for response targets, including previously saved plans."""
from copy import deepcopy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


def _d3fend_display_translations(view):
    """Overlay current Vietnamese display text without rewriting saved sources."""
    guidance = view.get('knowledge_guidance') or {}
    if guidance.get('kind') != 'd3fend':
        return
    directory = Path(__file__).resolve().parent.parent / 'rag' / 'documents' / 'd3fend' / 'vi'

    def read_index(name, field):
        try:
            value = json.loads((directory / name).read_text(encoding='utf-8'))
            result = value.get(field) if isinstance(value, dict) else None
            return result if isinstance(result, dict) else {}
        except (OSError, ValueError):
            return {}

    labels = read_index('labels_vi.json', 'labels')
    supplemental = read_index('titles_supplement_vi.json', 'titles')
    definitions = read_index('definitions_vi.json', 'definitions')
    prefix = 'http://d3fend.mitre.org/ontologies/d3fend.owl#'
    for key in ('d3fend_references', 'passages'):
        for ref in guidance.get(key) or []:
            if not isinstance(ref, dict):
                continue
            try:
                parsed = urlsplit(str(ref.get('source_url') or ''))
            except ValueError:
                continue
            path = unquote(parsed.path)
            if (parsed.scheme != 'https' or parsed.netloc != 'd3fend.mitre.org'
                    or not path.startswith('/technique/d3f:')):
                continue
            uri = prefix + path.removeprefix('/technique/d3f:').strip('/')
            entry = labels.get(uri) or supplemental.get(ref.get('id')) or {}
            english = entry.get('en') if isinstance(entry, dict) else None
            vietnamese = entry.get('vi') if isinstance(entry, dict) else None
            saved_title = str(ref.get('title') or '')
            if (isinstance(english, str) and isinstance(vietnamese, str) and vietnamese.strip()
                    and (saved_title == english or saved_title.endswith(' (' + english + ')'))):
                ref['display_title_vi'] = vietnamese

            # Only overlay a newer definition if its English source matches the
            # one saved in the immutable plan snapshot.
            match = re.search(r'^Definition:\s*(.*?)(?=^Source:|\Z)',
                              str(ref.get('text') or '').replace('\r\n', '\n'), re.M | re.S)
            definition = definitions.get(ref.get('id')) or {}
            if match and isinstance(definition, dict):
                digest = hashlib.sha256(match.group(1).strip().encode('utf-8')).hexdigest()
                text = definition.get('text')
                if digest == definition.get('source_sha256') and isinstance(text, str) and text.strip():
                    ref['display_definition_vi'] = text


def block_ip_reason(target, alert):
    """Reject protected or unverifiable IP targets without inferring attacker identity."""
    try:
        address = ipaddress.ip_address(str(target).strip())
    except ValueError:
        return 'Địa chỉ IP cần chặn không hợp lệ.'
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        return 'Địa chỉ IP nằm trong phạm vi được bảo vệ.'
    record = alert if isinstance(alert, dict) else {}
    manager = record.get('manager') if isinstance(record.get('manager'), dict) else {}
    protected = [manager.get('ip'), *os.getenv('RESPONSE_PROTECTED_TARGETS', '').split(',')]
    for value in protected:
        try:
            if address == ipaddress.ip_address(str(value).strip()):
                return 'Địa chỉ IP nằm trong danh sách được bảo vệ.'
        except ValueError:
            continue
    agent = record.get('agent') if isinstance(record.get('agent'), dict) else {}
    try:
        agent_ip = ipaddress.ip_address(str(agent.get('ip') or '').strip())
    except ValueError:
        return 'Không xác định được IP của Agent để kiểm tra mục tiêu chặn.'
    if agent_ip.is_unspecified or agent_ip.is_multicast or agent_ip.is_loopback:
        return 'Không xác định được IP của Agent để kiểm tra mục tiêu chặn.'
    if address == agent_ip:
        return 'Không được chặn IP của Agent đang được giám sát.'
    return None


def safe_plan_view(plan, alert):
    """Mark unsafe legacy proposals in the response without rewriting history."""
    view = deepcopy(plan)
    _d3fend_display_translations(view)
    if view.get('status') == 'executed' or view.get('schema_version') == 2:
        return view
    for action in view.get('actions') or []:
        if action.get('action') != 'block_ip' or action.get('status') not in {'proposed', 'approved'}:
            continue
        reason = block_ip_reason(action.get('target'), alert)
        if reason:
            action['status'] = 'rejected'
            action['policy_reasons'] = list(dict.fromkeys([*(action.get('policy_reasons') or []), reason]))
    return view
