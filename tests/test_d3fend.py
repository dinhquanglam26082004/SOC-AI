"""D3FEND ingestion and response grounding against local, isolated fixtures."""
import csv
from copy import deepcopy
import json
from pathlib import Path

import chromadb
import pytest

from rag import ingest, query
from agents import response_planner
from agents.response_safety import safe_plan_view


def test_official_catalog_contains_ontology_articles_and_inferred_mappings():
    docs = ingest.load_d3fend_documents()
    assert len(docs) == 271
    assert len({doc['id'] for doc in docs}) == len(docs)
    by_id = {doc['metadata']['d3fend_id']: doc for doc in docs}
    caa = by_id['D3-CAA']
    assert caa['metadata']['title'] == 'Phân tích nỗ lực kết nối (Connection Attempt Analysis)'
    assert caa['metadata']['title_en'] == 'Connection Attempt Analysis'
    assert caa['metadata']['translation_status'] == 'translated_label'
    assert caa['metadata']['type'] == 'd3fend'
    assert caa['metadata']['version'] == '1.6.0'
    assert 'Analyzing failed connections' in caa['text']
    assert 'Monitoring traffic to unallocated IP space' in caa['text']
    assert 'T1110.003 Password Spraying' in caa['text']
    assert 'T1071.004' not in caa['text']
    assert 'Operational activity mapping identifies activities' in by_id['D3-OAM']['text']
    assert 'MITRE ATT&CK Enterprise T1071.004 DNS' in by_id['D3-DNSTA']['text']
    assert 'MITRE inferred relationships via artifacts' in by_id['D3-DNSTA']['text']
    assert sum(item['metadata']['has_article'] for item in docs) == 191
    assert sum(item['metadata']['translation_status'] == 'translated_label' for item in docs) == 271
    assert sum(item['metadata']['definition_translation'] == 'machine' for item in docs) == 271
    assert 'Danh sách chặn DNS (DNS Denylisting)' in by_id['D3-DNSDL']['text']
    assert 'Định nghĩa tiếng Việt (dịch tự động): Chặn lưu lượng' in by_id['D3-DNSDL']['text']
    assert 'cần đối chiếu bản gốc' in by_id['D3-DNSDL']['text']
    assert 'Definition: Blocking DNS Network Traffic' in by_id['D3-DNSDL']['text']
    assert by_id['D3-RRID']['metadata']['title_vi'] == 'Chặn địa chỉ IP khi phân giải ngược'
    assert by_id['D3-RRID']['metadata']['title_en'] == 'Reverse Resolution IP Denylisting'
    assert 'Tên tiếng Việt do SOC-AI bổ sung' in by_id['D3-RRID']['text']
    assert 'Định nghĩa tiếng Việt (dịch tự động): Chặn tra cứu ngược' in by_id['D3-RRID']['text']
    assert 'Hệ thống con BIOS' in by_id['D3-PH']['text']
    assert 'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/' in by_id['D3-DNSDL']['text']
    assert 'Definition: Blocking a reverse lookup' in by_id['D3-RRID']['text']
    identifier = by_id['D3-ID']
    assert identifier['metadata']['title_vi'] == 'Phân tích định danh'
    assert 'Identifier Analysis' in identifier['text']
    assert 'Analyzing identifier artifacts' in identifier['text']
    assert 'URL(I)' not in identifier['text'].split('Definition:')[0]


def test_translated_label_must_match_official_ontology(monkeypatch):
    monkeypatch.setattr(ingest, 'load_d3fend_vietnamese_labels', lambda _: {
        'http://d3fend.mitre.org/ontologies/d3fend.owl#DNSDenylisting': {
            'en': 'A different English title', 'vi': 'Nhãn thử nghiệm'}})
    with pytest.raises(ValueError, match='translated label does not match'):
        ingest.load_d3fend_documents()


def test_supplemental_title_must_match_official_ontology(monkeypatch):
    monkeypatch.setattr(ingest, 'load_d3fend_supplemental_titles', lambda _: {
        'D3-ID': {'en':'Wrong English name', 'vi':'Nhãn thử'}})
    with pytest.raises(ValueError, match='supplemental title does not match'):
        ingest.load_d3fend_documents()


def test_missing_supplemental_title_keeps_english_original(monkeypatch):
    monkeypatch.setattr(ingest, 'load_d3fend_supplemental_titles', lambda _: {})
    identifier = next(doc for doc in ingest.load_d3fend_documents() if doc['metadata']['d3fend_id'] == 'D3-ID')
    assert identifier['metadata']['title'] == 'Identifier Analysis'
    assert identifier['metadata']['translation_status'] == 'untranslated'


def test_saved_d3fend_plan_displays_translation_without_rewriting_snapshot():
    english = 'Analyzing identifier artifacts such as IP address, domain names, or URL(I)s.'
    ref = {'id':'D3-ID', 'title':'Identifier Analysis',
           'source_url':'https://d3fend.mitre.org/technique/d3f:IdentifierAnalysis/',
           'text':'Definition: ' + english + '\n\nSource: https://example.test'}
    plan = {'schema_version':2, 'status':'proposed', 'knowledge_guidance':{
        'kind':'d3fend', 'sha256':'frozen-hash', 'passages':[ref], 'd3fend_references':[ref]}}
    original = deepcopy(plan)
    view = safe_plan_view(plan, {})
    for key in ('passages', 'd3fend_references'):
        shown = view['knowledge_guidance'][key][0]
        assert shown['display_title_vi'] == 'Phân tích định danh'
        assert shown['display_definition_vi'] == 'Phân tích các định danh như địa chỉ IP, tên miền hoặc URL.'
        assert shown['title'] == 'Identifier Analysis' and shown['text'] == ref['text']
    assert view['knowledge_guidance']['sha256'] == 'frozen-hash' and plan == original

    changed = deepcopy(plan)
    changed['knowledge_guidance']['passages'][0]['text'] = 'Definition: Different original.\n\nSource: https://example.test'
    changed_view = safe_plan_view(changed, {})
    assert 'display_definition_vi' not in changed_view['knowledge_guidance']['passages'][0]


def test_translated_definition_must_match_official_source(monkeypatch):
    monkeypatch.setattr(ingest, 'load_d3fend_vietnamese_definitions', lambda _: {
        'D3-DNSDL': {'text': 'Bản dịch thử', 'source_sha256': '0' * 64}})
    with pytest.raises(ValueError, match='translated definition does not match'):
        ingest.load_d3fend_documents()


def test_missing_definition_translation_does_not_replace_source(monkeypatch):
    monkeypatch.setattr(ingest, 'load_d3fend_vietnamese_definitions', lambda _: {})
    dns = next(doc for doc in ingest.load_d3fend_documents() if doc['metadata']['d3fend_id'] == 'D3-DNSDL')
    assert dns['metadata']['definition_translation'] == 'untranslated'
    assert 'Chưa có bản dịch định nghĩa' in dns['text']
    assert 'Definition: Blocking DNS Network Traffic' in dns['text']


def test_duplicate_ids_are_rejected_before_indexing(tmp_path):
    root = tmp_path / 'd3fend'
    root.mkdir()
    source = Path(ingest.DOCS_ROOT) / 'd3fend' / ingest.D3FEND_FILENAME
    with source.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        row = next(reader)
        fields = reader.fieldnames
    with (root / ingest.D3FEND_FILENAME).open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows([row, row])
    with pytest.raises(ValueError, match='duplicate'):
        ingest.load_d3fend_documents(tmp_path)


def test_exact_d3fend_lookup_is_scoped_and_needs_no_embedder(monkeypatch):
    class Collection:
        def count(self):
            return 10

        def get(self, **kwargs):
            assert kwargs['where'] == {'$and': [{'type': 'd3fend'}, {'d3fend_id': 'D3-CAA'}]}
            return {'ids': ['d3fend_D3-CAA'], 'documents': ['Connection Attempt Analysis'],
                    'metadatas': [{'type': 'd3fend', 'd3fend_id': 'D3-CAA'}]}

    monkeypatch.setattr(query, '_get_collection', lambda: Collection())
    monkeypatch.setattr(query, '_get_embedder', lambda: pytest.fail('Exact lookup loaded the embedder'))
    result = query.smart_retrieve('D3-CAA là gì?', top_k=3, doc_type='d3fend', strict_corpus=True)
    assert result['ids'] == ['d3fend_D3-CAA']


def test_attack_mapping_retrieval_uses_any_id_and_requires_an_inferred_relation(monkeypatch):
    docs = {
        'D3-A': 'Definition: Example.\n- MITRE ATT&CK Enterprise T1122.001 Example | defense analyzes data',
        'D3-B': 'Definition: Example.\n- MITRE ATT&CK Enterprise T3344 Another | defense blocks data',
        'D3-C': 'Definition: T1122.001 is mentioned here, but it is not an inferred relationship.',
    }
    class Collection:
        def get(self, *, where, where_document, include):
            ids = [key for key, text in docs.items() if where_document['$contains'] in text]
            return {'documents': [docs[key] for key in ids],
                    'metadatas': [{'type':'d3fend','d3fend_id':key} for key in ids]}
        def query(self, *, query_embeddings, n_results, where, include):
            ids = where['$and'][1]['d3fend_id']['$in']
            return {'ids': [[f'd3fend_{key}' for key in ids]],
                    'documents': [[docs[key] for key in ids]],
                    'metadatas': [[{'type':'d3fend','d3fend_id':key} for key in ids]],
                    'distances': [[0.2] * len(ids)]}
    class Embedder:
        def encode(self, _): return [0.0, 1.0]
    monkeypatch.setattr(query, '_get_collection', lambda: Collection())
    monkeypatch.setattr(query, '_get_embedder', lambda: Embedder())
    first = query.d3fend_related_to_attack('first', ['T1122.001'])
    second = query.d3fend_related_to_attack('second', ['T3344'])
    assert [m['d3fend_id'] for m in first['metadatas']] == ['D3-A']
    assert first['metadatas'][0]['matched_attack_ids'] == ['T1122.001']
    assert [m['d3fend_id'] for m in second['metadatas']] == ['D3-B']
    assert query.d3fend_related_to_attack('parent', ['T1122'])['ids'] == []


def test_semantic_score_filter_is_data_driven_and_does_not_set_a_document_count():
    close_then_distant = {'documents':list(range(5)), 'distances':[0.1, 0.11, 0.12, 0.8, 0.9]}
    same_score = {'documents':list(range(20)), 'distances':[0.5] * 20}
    assert response_planner._semantic_relevance_count(close_then_distant) == 2
    assert response_planner._semantic_relevance_count(same_score) == 20
    assert response_planner._semantic_relevance_count({'documents':list(range(20))}) == 20


def test_response_search_uses_technique_names_and_ids_from_each_alert(monkeypatch):
    calls = []
    def semantic(question, **kwargs):
        calls.append(('semantic', question, kwargs))
        return {'documents':['Definition: Semantic result.'],
                'metadatas':[{'type':'d3fend','d3fend_id':'D3-B','title':'Other'}]}
    def related(question, attack_ids, **kwargs):
        calls.append(('mapped', question, attack_ids))
        return {'documents':['Definition: Mapped result.'],
                'metadatas':[{'type':'d3fend','d3fend_id':'D3-A','title':'Mapped',
                              'matched_attack_ids':attack_ids}]}
    monkeypatch.setattr(query, 'smart_retrieve', semantic)
    monkeypatch.setattr(query, 'keyword_d3fend', lambda *args, **kwargs: {'documents':[], 'metadatas':[]})
    monkeypatch.setattr(query, 'd3fend_related_to_attack', related)
    for attack_id, name in [('T1122.001', 'Protocol Example'), ('T3344', 'Account Example')]:
        alert = {'rule': {'description':'generic event', 'mitre': {'id':[attack_id], 'technique':[name]}}}
        refs = response_planner.retrieve_d3fend_references(alert, {}, None)
        assert name in calls[-2][1] and calls[-1][2] == [attack_id]
        by_id = {ref['id']:ref for ref in refs}
        assert set(by_id) == {'D3-A','D3-B'}
        assert by_id['D3-A']['retrieval_method'] == 'attack_mapping'
        assert by_id['D3-A']['matched_attack_ids'] == [attack_id]


def test_keyword_search_ranks_short_index_without_changing_full_sources(monkeypatch):
    class Collection:
        def get(self, *, where=None, ids=None, include=None):
            data = {
                'a': ('Complete source A', {'type':'d3fend', 'd3fend_id':'D3-A',
                    'title_en':'Authentication Event Thresholding', 'search_summary':'Authentication events and baseline'}),
                'b': ('Complete source B', {'type':'d3fend', 'd3fend_id':'D3-B',
                    'title_en':'Network Analysis', 'search_summary':'Analyze network connections'}),
            }
            selected = list(data) if ids is None else list(reversed(ids))
            result = {'ids':selected, 'metadatas':[data[key][1] for key in selected]}
            if 'documents' in include:
                result['documents'] = [data[key][0] for key in selected]
            return result
    monkeypatch.setattr(query, '_get_collection', lambda: Collection())
    result = query.keyword_d3fend('authentication threshold', top_k=1)
    assert result['ids'] == ['a']
    assert result['documents'] == ['Complete source A']
    assert query.keyword_d3fend('wordsnotfound', top_k=1)['ids'] == []


def test_retrieval_combines_signals_and_preserves_matched_attack_ids(monkeypatch):
    def record(identifier, **extra):
        return {'type':'d3fend', 'd3fend_id':identifier, 'title':identifier, **extra}
    monkeypatch.setattr(query, 'smart_retrieve', lambda *a, **k: {
        'documents':['semantic A', 'semantic B'],
        'metadatas':[record('D3-A'), record('D3-B')], 'distances':[0.1, 0.2]})
    monkeypatch.setattr(query, 'keyword_d3fend', lambda *a, **k: {
        'documents':['keyword B', 'keyword C'],
        'metadatas':[record('D3-B'), record('D3-C')]})
    monkeypatch.setattr(query, 'd3fend_related_to_attack', lambda *a, **k: {
        'documents':['mapped B'],
        'metadatas':[record('D3-B', matched_attack_ids=['T1122.001'])]})
    monkeypatch.setenv('RESPONSE_D3FEND_MAX_REFERENCES', '2')
    refs = response_planner.retrieve_d3fend_references(
        {'rule':{'description':'example incident', 'mitre':{'id':['T1122.001']}}}, {}, None)
    assert len(refs) == 2 and refs[0]['id'] == 'D3-B'
    assert refs[0]['matched_attack_ids'] == ['T1122.001']
    assert set(refs[0]['retrieval_methods']) == {'semantic', 'keyword', 'attack_mapping'}
    assert refs[0]['text'] == 'semantic B'


def test_embedding_uses_short_definition_but_retains_original_document():
    doc = next(item for item in ingest.load_d3fend_documents() if item['metadata']['d3fend_id'] == 'D3-DNSDL')
    before = doc['text']
    summary = ingest.embedding_text(doc)
    assert 'DNS Denylisting' in summary and 'Blocking DNS Network Traffic' in summary
    assert 'MITRE inferred relationships' not in summary
    assert len(summary) < len(before) and doc['text'] == before
    assert doc['metadata']['embedding_profile'] == ingest.D3FEND_EMBEDDING_PROFILE
    assert ingest.embedding_text({'text':'unchanged','metadata':{'type':'playbooks'}}) == 'unchanged'


def test_incremental_import_preserves_existing_documents(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'db')
    client = chromadb.PersistentClient(path=db_path, settings=chromadb.Settings(anonymized_telemetry=False))
    collection = client.create_collection('test_knowledge')
    collection.add(ids=['existing', 'd3fend_D3-PHAM'],
                   documents=['Existing playbook', 'Previously indexed physical access'],
                   embeddings=[[1.0, 0.0], [1.0, 0.0]],
                   metadatas=[{'type': 'playbooks'}, {'type':'d3fend','d3fend_id':'D3-PHAM'}])

    class FakeEmbeddings(list):
        def tolist(self):
            return self

    class FakeModel:
        def __init__(self, *_):
            pass

        def encode(self, texts, **_):
            return FakeEmbeddings([[0.0, 1.0] for _ in texts])

    monkeypatch.setattr(ingest, 'CHROMA_PATH', db_path)
    monkeypatch.setattr(ingest, 'COLLECTION_NAME', 'test_knowledge')
    monkeypatch.setattr(ingest, 'SentenceTransformer', FakeModel)
    ingest.main(['--only', 'd3fend'])
    ingest.main(['--only', 'd3fend'])
    assert collection.count() == 243
    assert collection.get(ids=['existing'])['ids'] == ['existing']
    assert collection.get(ids=['d3fend_D3-PHAM'])['ids'] == []
    assert collection.get(where={'d3fend_id': 'D3-CAA'})['ids'] == ['d3fend_D3-CAA']
    assert 'd3fend_D3-ID' in collection.get(where_document={'$contains':'Identifier Analysis'})['ids']
    assert 'd3fend_D3-ID' in collection.get(where_document={'$contains':'Phân tích định danh'})['ids']
    from rag.d3fend_search_index import SIDECAR_NAME, storage_revision
    sidecar = json.loads((Path(db_path) / SIDECAR_NAME).read_text(encoding='utf-8'))
    assert sidecar['revision'] == storage_revision(db_path, str(collection.id))
    assert 'D3-DNSTA' in sidecar['index']['relations']['T1071.004']
    assert all(row['id'] != 'd3fend_D3-PHAM' for row in sidecar['index']['rows'])


def test_response_receives_reference_but_cannot_use_it_as_playbook_citation(monkeypatch):
    ref = {'id': 'D3-CAA', 'title': 'Connection Attempt Analysis', 'text': 'Reference'}
    monkeypatch.setattr(response_planner, 'retrieve_d3fend_references', lambda *_: [ref])
    playbook = {'status': 'matched', 'playbook_id': 'PB-TEST', 'playbook_name': 'Test',
                'playbook_source': 'test.txt', 'playbook_text': 'RESPONSE:\n1. Preserve evidence.'}
    captured = []

    def client(messages, **_):
        captured.append(json.loads(messages[1]['content']))
        return {'message': {'content': json.dumps({'summary': 'Kiểm tra', 'actions': [{
            'action': 'collect_forensics', 'target': '001', 'reason': 'Bảo toàn',
            'evidence_ids': [], 'guidance_ids': ['D3-CAA']}]})}}

    plan = response_planner.plan_response(alert={'agent': {'id': '001'}}, report={}, verdict='inconclusive',
                                          evidence=[], playbook=playbook, client=client, guidance_mode='playbook')
    assert 'd3fend_references' not in captured[0]['knowledge_guidance']
    assert plan['knowledge_guidance']['d3fend_references'] == [ref]
    assert plan['actions'][0]['status'] == 'rejected'


def test_response_context_retains_relevant_inferred_mapping(monkeypatch):
    text = ('MITRE D3FEND D3-DNSTA\n' + 'Description. ' * 100 + '\n'
            '- MITRE ATT&CK Enterprise T1071.004 DNS | defense analyzes DNS traffic\n'
            '- MITRE ATT&CK Enterprise T1110 Brute Force | defense analyzes other traffic')
    monkeypatch.setattr(query, 'smart_retrieve', lambda *args, **kwargs: {
        'documents': [text], 'metadatas': [{'type': 'd3fend', 'd3fend_id': 'D3-DNSTA',
                                           'title': 'DNS Traffic Analysis'}]})
    monkeypatch.setattr(query, 'd3fend_related_to_attack', lambda *args, **kwargs: {'documents': [], 'metadatas': []})
    # Keyword search would otherwise read the real local index.
    monkeypatch.setattr(query, 'keyword_d3fend', lambda *args, **kwargs: {'documents': [], 'metadatas': []})
    refs = response_planner.retrieve_d3fend_references(
        {'rule': {}}, {'mitre_techniques': ['T1071.004']}, {'playbook_name': 'DNS'})
    assert len(refs) == 1
    assert 'T1071.004 DNS' in refs[0]['text']
    assert 'T1110 Brute Force' in refs[0]['text']  # Preserve the indexed source in the saved plan.
