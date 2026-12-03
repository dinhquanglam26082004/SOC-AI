"""Historical alert classification and parsing helpers. No tool routing or automatic queries."""
import os
import re
from datetime import datetime, timedelta, timezone

DNS_RULES = {'100151', '100152', '100153', '100154', '100155', '100156', '100157', '100181', '100183'}
DNS_GROUPS = {'zeek_dns_anomaly', 'zeek_dns_tunneling'}

def routing_enabled():
    return False  # compatibility: the old routing flag is retired


def classify(alert):
    """Return a profile name, or None when the alert type is not recognised."""
    rule = alert.get('rule') or {}
    rid = str(rule.get('id') or '')
    groups = {str(g).lower() for g in rule.get('groups') or []}
    mitre = {str(m) for m in ((rule.get('mitre') or {}).get('id') or [])}
    desc = str(rule.get('description') or '').lower()
    if listener_change(alert):
        return 'endpoint_listener_change'
    if rid in DNS_RULES or groups & DNS_GROUPS or 'T1071.004' in mitre or 'dns tunneling' in desc:
        return 'dns_tunneling'
    if rid in {'521', '5132'} or ('rootcheck' in groups and ('rootkit' in desc or 'hidden' in desc)):
        return 'rootkit'
    if groups & {'syscheck', 'fim'} or rid in {'550', '553', '554'}:
        return 'file_integrity'
    if groups & {'web', 'zeek_http', 'attack', 'web_attack'} or rid.startswith('10013'):
        return 'web'
    if groups & {'authentication_failed', 'authentication_failures', 'sshd', 'invalid_login'} or rid in {'2502', '5710', '5712', '5716', '100172'}:
        return 'authentication'
    if rid in {'101200', '101201', '101202', '5901'} or 'account_management' in groups:
        return 'account_management'
    if groups & {'sudo', 'su', 'privilege_escalation'}:
        return 'privilege'
    if groups & {'zeek_scan', 'zeek_dos', 'recon'} or rid in {'100141', '100142', '100143', '100145'} \
            or (alert.get('detection') or {}).get('category') == 'suspected_dos':
        return 'network_scan_dos'
    return None


def listener_change(alert):
    """Recognize the source event, without relying on a Wazuh rule number."""
    description = str((alert.get('rule') or {}).get('description') or '').lower()
    location = str((alert.get('raw_event') or {}).get('location') or '').lower()
    return ('listened ports status changed' in description or
            'listening ports' in description or location == 'netstat listening ports')


def tools_for(alert, all_tools):
    return [name for name in all_tools if name != 'get_alert']


def context_hint(alert):
    return None


def _query(alert):
    data = alert.get('zeek_data') or ((alert.get('raw_event') or {}).get('data')) or {}
    query = data.get('query') if isinstance(data, dict) else None
    return query.strip().lower().rstrip('.') if isinstance(query, str) and query.strip() else None


def parent_domain(query):
    """Infer a bounded ASCII suffix, not an authoritative registrable domain.

    Zeek may render bytes as literal \\xNN sequences. An iodine payload can
    occupy several leading labels, so discard unsafe leading labels as well as
    the first label. Never truncate a name or return a single-label suffix.
    """
    if not isinstance(query, str):
        return None
    query = query.strip().lower().rstrip('.')
    if not query or query.endswith('.arpa'):
        return None
    labels = query.split('.')
    if len(labels) < 2 or any(not label for label in labels):
        return None
    if len(labels) >= 3:
        labels = labels[1:]
    valid = lambda label: re.fullmatch(r'[a-z0-9_-]{1,63}', label) is not None
    while len(labels) >= 2 and (not all(valid(label) for label in labels) or len('.'.join(labels)) > 253):
        labels = labels[1:]
    suffix = '.'.join(labels)
    return suffix if len(labels) >= 2 and len(suffix) >= 3 else None


def _stamp(value):
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def baseline_calls(alert, scope_since, scope_until):
    return []  # no rule-selected tool execution
