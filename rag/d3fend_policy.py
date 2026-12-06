"""Apply the operator's lab scope without editing MITRE's source corpus."""
import json
from pathlib import Path
import re


POLICY_PATH = Path(__file__).resolve().parent / 'documents' / 'd3fend' / 'soc_lab_exclusions.json'


def excluded_ids(path=None):
    """Load a validated, explicit list of techniques outside this lab's scope."""
    source = Path(path) if path is not None else POLICY_PATH
    try:
        policy = json.loads(source.read_text(encoding='utf-8'))
        if (not isinstance(policy, dict) or policy.get('schema_version') != 1
                or policy.get('scope') != 'soc-lab' or not isinstance(policy.get('groups'), list)):
            raise ValueError('invalid policy structure')
        ids = set()
        for group in policy['groups']:
            if not isinstance(group, dict) or not isinstance(group.get('ids'), list):
                raise ValueError('invalid policy group')
            for value in group['ids']:
                if not isinstance(value, str) or not re.fullmatch(r'D3-[A-Z0-9]+', value) or value in ids:
                    raise ValueError('invalid or duplicate D3FEND identifier')
                ids.add(value)
        return frozenset(ids)
    except (OSError, ValueError, TypeError) as exc:
        raise ValueError(f'Không đọc được danh sách loại trừ D3FEND của lab: {source.name}') from exc


def filter_documents(documents, excluded):
    """Leave all non-D3FEND documents and allowed D3FEND techniques unchanged."""
    return [doc for doc in documents
            if not (doc.get('metadata', {}).get('type') == 'd3fend'
                    and doc.get('metadata', {}).get('d3fend_id') in excluded)]


def remove_excluded_from_collection(collection, excluded):
    """Remove only existing D3FEND records selected by the validated policy."""
    if not excluded:
        return 0
    found = collection.get(ids=[f'd3fend_{identifier}' for identifier in sorted(excluded)],
                           include=['metadatas'])
    doomed = [doc_id for doc_id, meta in zip(found['ids'], found['metadatas'])
              if isinstance(meta, dict) and meta.get('type') == 'd3fend'
              and meta.get('d3fend_id') in excluded]
    if doomed:
        collection.delete(ids=doomed)
    return len(doomed)
