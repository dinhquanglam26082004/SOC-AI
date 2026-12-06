"""D3FEND retrieval optimizations preserve results and refresh with the corpus."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import os
import re
import threading
import time

import chromadb
import pytest

from agents import response_planner
from rag import d3fend_search_index as index
from rag import query

ORIGINAL_GET_COLLECTION = query._get_collection


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    path = tmp_path / 'chroma'
    client = chromadb.PersistentClient(path=str(path), settings=chromadb.Settings(anonymized_telemetry=False))
    collection = client.create_collection(name='test-d3fend-speed')
    collection.add(
        ids=['a', 'b', 'c'], embeddings=[[1., 0.], [0., 1.], [0.8, 0.2]],
        documents=['Definition: Example.\n- MITRE ATT&CK Enterprise T1122.001 Example | defense analyzes',
                   'Definition: Example.\n- MITRE ATT&CK Enterprise T3344 Example | defense blocks',
                   'Definition: T1122.001 is mentioned without a relationship.'],
        metadatas=[{'type':'d3fend','d3fend_id':'D3-A','title_en':'Authentication Event Thresholding',
                    'search_summary':'Authentication events and baseline'},
                   {'type':'d3fend','d3fend_id':'D3-B','title_en':'Network Analysis',
                    'search_summary':'Analyze network connections'},
                   {'type':'d3fend','d3fend_id':'D3-C','title_en':'Authentication Analysis',
                    'search_summary':'Analyze authentication data'}],
    )
    monkeypatch.setattr(query, 'CHROMA_PATH', str(path))
    monkeypatch.setattr(query, '_get_collection', lambda: collection)
    monkeypatch.setattr(index, '_cached_key', None)
    monkeypatch.setattr(index, '_cached_index', None)
    return path, client, collection


def test_vector_is_shared_within_request_and_not_across_requests(corpus, monkeypatch):
    calls = []
    class Embedder:
        def encode(self, text):
            calls.append(text)
            return [1., 0.]
    monkeypatch.setattr(query, '_get_embedder', lambda: Embedder())
    with query.shared_query_vectors():
        assert query.smart_retrieve('authentication', top_k=3, doc_type='d3fend', strict_corpus=True)['ids']
        assert query.d3fend_related_to_attack('authentication', ['T1122.001'])['ids']
        assert calls == ['authentication']
    with query.shared_query_vectors():
        query.smart_retrieve('authentication', top_k=3, doc_type='d3fend', strict_corpus=True)
    assert calls == ['authentication', 'authentication']


def test_response_search_uses_one_embedding_for_both_vector_paths(corpus, monkeypatch):
    calls = []
    class Embedder:
        def encode(self, text):
            calls.append(text)
            return [1., 0.]
    monkeypatch.setattr(query, '_get_embedder', lambda: Embedder())
    alert = {'rule': {'description': 'authentication', 'mitre': {'id': ['T1122.001']}}}
    result = response_planner.retrieve_d3fend_references(alert, {}, None)
    assert result and len(calls) == 1


def test_keyword_index_keeps_original_ranking_scores_and_sources(corpus, monkeypatch):
    _, _, collection = corpus
    with monkeypatch.context() as patch:
        patch.setattr(query, 'get_search_index', lambda *_: None)
        baseline = query.keyword_d3fend('authentication network analysis', top_k=3)
    optimized = query.keyword_d3fend('authentication network analysis', top_k=3)
    assert optimized == baseline
    assert optimized['documents'] == [dict(zip(collection.get(include=['documents'])['ids'],
                                              collection.get(include=['documents'])['documents']))[i]
                                      for i in optimized['ids']]


def test_relation_index_matches_original_relationship_filter(corpus):
    path, _, collection = corpus
    original = collection.get(include=['documents', 'metadatas'])
    built = index.build_index(collection)
    for attack_id in ('T1122.001', 'T1122', 'T3344'):
        found = collection.get(where={'type':'d3fend'}, where_document={'$contains': attack_id},
                               include=['documents','metadatas'])
        pattern = re.compile(r'^- MITRE ATT&CK [^\n]*?\b' + re.escape(attack_id) + r'(?=\s|\||$)', re.M)
        expected = {m['d3fend_id'] for text, m in zip(found['documents'],found['metadatas'])
                    if pattern.search(text or '')}
        assert set(built['relations'].get(attack_id, [])) == expected
    assert index.write_search_index(collection, path) == 3
    assert (path / index.SIDECAR_NAME).is_file()
    assert collection.get(include=['documents', 'metadatas']) == original


def test_persisted_index_loads_without_rebuilding_and_then_stays_in_memory(corpus, monkeypatch):
    path, _, collection = corpus
    index.write_search_index(collection, path)
    monkeypatch.setattr(index, 'build_index', lambda *_: pytest.fail('Current sidecar was rebuilt'))
    first = index.get_search_index(collection, path)
    assert first['relations']['T1122.001'] == ['D3-A']
    monkeypatch.setattr(index, '_read_sidecar', lambda *_: pytest.fail('Cached index was read again'))
    assert index.get_search_index(collection, path) is first


def test_unrelated_file_timestamp_change_does_not_invalidate_the_sidecar(corpus, monkeypatch):
    path, _, collection = corpus
    index.write_search_index(collection, path)
    before = index.storage_revision(path, str(collection.id))
    db = path / 'chroma.sqlite3'
    stat = db.stat()
    os.utime(db, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    assert index.storage_revision(path, str(collection.id)) == before
    monkeypatch.setattr(index, 'build_index', lambda *_: pytest.fail('Unchanged corpus was rebuilt'))
    assert index.get_search_index(collection, path)['relations']['T1122.001'] == ['D3-A']


def test_unreadable_revision_falls_back_to_uncached_search(corpus, monkeypatch):
    path, _, collection = corpus
    assert index.get_search_index(collection, path)
    monkeypatch.setattr(index, 'storage_revision', lambda *_: None)
    assert index.get_search_index(collection, path) is None
    assert query.keyword_d3fend('thresholding')['ids'] == ['a']


def test_cache_and_sidecar_refresh_after_in_place_corpus_changes(corpus, monkeypatch):
    path, _, collection = corpus
    index.write_search_index(collection, path)
    first = index.get_search_index(collection, path)
    assert first['relations']['T1122.001'] == ['D3-A']
    assert query.keyword_d3fend('thresholding')['ids'] == ['a']
    monkeypatch.setattr(query, '_get_embedder', lambda: type('Embedder', (), {'encode':lambda self, _: [1.,0.]})())
    before_revision = index.storage_revision(path, str(collection.id))
    collection.update(ids=['a'], metadatas=[{'type':'d3fend','d3fend_id':'D3-A',
        'title_en':'Changed technique','search_summary':'new source'}])
    assert index.storage_revision(path, str(collection.id)) != before_revision
    assert query.keyword_d3fend('thresholding')['ids'] == []
    assert query.keyword_d3fend('changed')['ids'] == ['a']
    collection.update(ids=['a'], embeddings=[[1.,0.]],
        documents=['- MITRE ATT&CK Enterprise T5555 New mapping | defense analyzes'])
    assert query.d3fend_related_to_attack('new mapping', ['T1122.001'])['ids'] == []
    assert query.d3fend_related_to_attack('new mapping', ['T5555'])['ids'] == ['a']


def test_corrupt_sidecar_falls_back_to_current_collection(corpus):
    path, _, collection = corpus
    index.write_search_index(collection, path)
    (path / index.SIDECAR_NAME).write_text('{not valid JSON', encoding='utf-8')
    fresh = index.get_search_index(collection, path)
    assert fresh['relations']['T1122.001'] == ['D3-A']


def test_collection_recreation_does_not_keep_an_old_handle(corpus, monkeypatch):
    path, client, _ = corpus
    monkeypatch.setattr(query, '_get_collection', ORIGINAL_GET_COLLECTION)
    monkeypatch.setattr(query, 'COLLECTION_NAME', 'test-d3fend-speed')
    monkeypatch.setattr(query, '_client', None)
    monkeypatch.setattr(query, '_collection', None)
    monkeypatch.setattr(query, '_collection_path', None)
    monkeypatch.setattr(query, '_collection_revision', None)
    before = query._get_collection()
    old_id = before.id
    client.delete_collection('test-d3fend-speed')
    replacement = client.create_collection('test-d3fend-speed')
    replacement.add(ids=['new'], documents=['new'], embeddings=[[1.,0.]],
                    metadatas=[{'type':'d3fend','d3fend_id':'D3-NEW','title_en':'New'}])
    after = query._get_collection()
    assert after.id != old_id and after.id == replacement.id
    assert after.get()['ids'] == ['new']


def test_embedder_initializes_only_once_with_concurrent_calls(monkeypatch):
    calls = []
    result = object()
    def create():
        calls.append(1)
        time.sleep(.05)
        return result
    monkeypatch.setattr(query, '_embedder', None)
    monkeypatch.setattr(query, '_embedder_error', None)
    monkeypatch.setattr(query, '_EmbedderWrapper', create)
    with ThreadPoolExecutor(max_workers=6) as pool:
        values = list(pool.map(lambda _: query._get_embedder(), range(6)))
    assert calls == [1] and all(value is result for value in values)


def test_startup_prewarms_in_background(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import api.app as app_module
    done = threading.Event()
    async def idle_worker(_):
        await asyncio.Event().wait()
    monkeypatch.setenv('WAZUH_ENABLED', 'false')
    monkeypatch.setenv('TELEGRAM_BOT_TOKEN', '')
    monkeypatch.setenv('TELEGRAM_CHAT_ID', '')
    monkeypatch.setenv('RAG_PREWARM', 'true')
    monkeypatch.setattr(app_module, 'ai_worker', idle_worker)
    monkeypatch.setattr(query, 'prewarm_retrieval', done.set)
    with TestClient(app_module.create_app(tmp_path / 'runtime.sqlite3', workers=True)) as client:
        assert client.get('/health').status_code == 200
        assert done.wait(3)


def test_prewarm_failure_does_not_block_startup(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import api.app as app_module
    attempted = threading.Event()
    async def idle_worker(_):
        await asyncio.Event().wait()
    def fail():
        attempted.set()
        raise RuntimeError('test-only initialization failure')
    monkeypatch.setenv('WAZUH_ENABLED', 'false')
    monkeypatch.setenv('TELEGRAM_BOT_TOKEN', '')
    monkeypatch.setenv('TELEGRAM_CHAT_ID', '')
    monkeypatch.setenv('RAG_PREWARM', 'true')
    monkeypatch.setattr(app_module, 'ai_worker', idle_worker)
    monkeypatch.setattr(query, 'prewarm_retrieval', fail)
    with TestClient(app_module.create_app(tmp_path / 'runtime.sqlite3', workers=True)) as client:
        assert attempted.wait(3)
        assert client.get('/health').status_code == 200
