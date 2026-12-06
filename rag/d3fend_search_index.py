"""Versioned, derived D3FEND keyword and ATT&CK-relation search indexes.

The Chroma collection remains the source of truth. A sidecar is usable only
while its collection ID and metadata sequence still match; otherwise the index
is rebuilt from the current collection. No incident data is stored here.
"""
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
from collections import Counter
from pathlib import Path

SCHEMA_VERSION = 2
SIDECAR_NAME = 'd3fend-search-index-v2.json'
STOPWORDS = frozenset('''a an and are as at be by for from how in into is it of on or
    that the their these this those through to via was were with do does not what when where
    incident report observed question analytical need please need hãy cho các của có được để một
    những như này từ trong và với về việc là theo khi được do hay không đã đang'''.split())
_ATTACK_LINE = re.compile(r'^- MITRE ATT&CK [^\n]*$', re.M)
_ATTACK_ID = re.compile(r'\bT\d{4}(?:\.\d{3})?(?=\s|\||$)')
_lock = threading.RLock()
_cached_key = None
_cached_index = None


def keyword_tokens(text):
    return [word for word in re.findall(r'[^\W_]+', str(text or '').casefold(), re.UNICODE)
            if len(word) >= 3 and not word.isdigit() and word not in STOPWORDS]


def storage_revision(path, collection_id):
    """Read the pinned Chroma metadata-segment revision, or fail closed.

    SQLite file timestamps can change at startup without a corpus update.
    The Chroma metadata segment's sequence changes on upsert and deletion.
    """
    if not collection_id:
        return None
    database = (Path(path) / 'chroma.sqlite3').resolve()
    db = None
    try:
        db = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=.2)
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        exists = db.execute('SELECT 1 FROM collections WHERE id=?', (str(collection_id),)).fetchone()
        segments = db.execute('''SELECT s.id, m.seq_id FROM segments s
            LEFT JOIN max_seq_id m ON m.segment_id=s.id
            WHERE s.collection=? AND s.scope='METADATA' ORDER BY s.id''',
            (str(collection_id),)).fetchall()
        if not exists or not segments:
            return None
        return {'collection_id': str(collection_id), 'metadata_segments': [list(row) for row in segments]}
    except (OSError, sqlite3.Error, ValueError):
        return None
    finally:
        if db is not None:
            db.close()


def build_index(collection):
    """Derive indexes from the actual indexed D3FEND records, never fixed IDs."""
    entries = collection.get(where={'type': 'd3fend'}, include=['documents', 'metadatas'])
    ids = entries.get('ids') or []
    documents = entries.get('documents') or []
    metadata = entries.get('metadatas') or []
    if len(ids) != len(documents) or len(ids) != len(metadata):
        raise ValueError('Inconsistent D3FEND collection snapshot')
    rows, frequencies, relations = [], Counter(), {}
    for item_id, text, meta in zip(ids, documents, metadata):
        if not isinstance(meta, dict):
            continue
        title = str(meta.get('title_en') or meta.get('title') or '')
        tokens = keyword_tokens((title + ' ') * 2 + str(meta.get('search_summary') or ''))
        if tokens:
            counts = Counter(tokens)
            rows.append({'id': item_id, 'length': len(tokens), 'counts': dict(counts)})
            frequencies.update(counts.keys())
        defense_id = meta.get('d3fend_id')
        if defense_id:
            for line in _ATTACK_LINE.findall(str(text or '')):
                for attack_id in _ATTACK_ID.findall(line):
                    linked = relations.setdefault(attack_id, [])
                    if defense_id not in linked:
                        linked.append(defense_id)
    return {'rows': rows, 'document_frequency': dict(frequencies), 'relations': relations}


def _serialized(index):
    return json.dumps(index, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _read_sidecar(path, revision, collection_id):
    try:
        with (Path(path) / SIDECAR_NAME).open(encoding='utf-8') as source:
            payload = json.load(source)
        index = payload['index']
        if (payload.get('schema') != SCHEMA_VERSION or payload.get('revision') != revision or
                payload.get('collection_id') != collection_id or
                payload.get('sha256') != hashlib.sha256(_serialized(index).encode('utf-8')).hexdigest() or
                not isinstance(index, dict) or not isinstance(index.get('rows'), list) or
                not isinstance(index.get('document_frequency'), dict) or
                not isinstance(index.get('relations'), dict)):
            return None
        return index
    except (OSError, ValueError, TypeError, KeyError):
        return None


def write_search_index(collection, path):
    """Build and atomically persist a sidecar after ingestion, if the corpus is stable."""
    collection_id = str(getattr(collection, 'id', '') or '')
    revision = storage_revision(path, collection_id)
    if revision is None or not collection_id:
        raise RuntimeError('Cannot establish Chroma collection revision')
    index = build_index(collection)
    if storage_revision(path, collection_id) != revision:
        raise RuntimeError('Chroma changed while building the D3FEND index')
    payload = {'schema': SCHEMA_VERSION, 'collection_id': collection_id, 'revision': revision,
               'sha256': hashlib.sha256(_serialized(index).encode('utf-8')).hexdigest(), 'index': index}
    directory = Path(path)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=directory,
                                         prefix='.d3fend-index-', suffix='.tmp', delete=False) as target:
            temp_path = Path(target.name)
            json.dump(payload, target, ensure_ascii=False, separators=(',', ':'))
        if storage_revision(path, collection_id) != revision:
            raise RuntimeError('Chroma changed before publishing the D3FEND index')
        os.replace(temp_path, directory / SIDECAR_NAME)
        temp_path = None
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return len(index['rows'])


def get_search_index(collection, path):
    """Return a current in-memory index or None when freshness cannot be proven."""
    global _cached_key, _cached_index
    collection_id = str(getattr(collection, 'id', '') or '')
    if not collection_id:
        return None
    with _lock:
        revision = storage_revision(path, collection_id)
        if revision is None:
            return None
        key = (str(Path(path).resolve()), collection_id, json.dumps(revision, separators=(',', ':')))
        if key == _cached_key:
            return _cached_index
        index = _read_sidecar(path, revision, collection_id)
        if index is None:
            try:
                index = build_index(collection)
            except Exception:
                return None
        if storage_revision(path, collection_id) != revision:
            return None
        _cached_key, _cached_index = key, index
        return index
