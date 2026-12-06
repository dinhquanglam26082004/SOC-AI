"""Lab D3FEND scope: keep the official corpus and remove only chosen index entries."""
import json

import chromadb
import pytest

from rag import ingest
from rag.d3fend_policy import excluded_ids, filter_documents, remove_excluded_from_collection


def test_lab_policy_filters_only_the_29_previously_selected_techniques():
    excluded = excluded_ids()
    assert len(excluded) == 29
    raw = ingest.load_d3fend_documents()
    assert len(raw) == 271
    assert any(doc['metadata']['d3fend_id'] == 'D3-PHAM' for doc in raw)
    filtered = filter_documents(raw, excluded)
    ids = {doc['metadata']['d3fend_id'] for doc in filtered}
    assert len(filtered) == 242
    assert not (ids & excluded)
    assert {'D3-DNSDL', 'D3-DNSTA', 'D3-CAA', 'D3-FA'} <= ids


def test_filter_preserves_non_d3fend_documents_even_with_matching_metadata():
    rows = [{'id':'playbook', 'metadata':{'type':'playbooks', 'd3fend_id':'D3-PHAM'}},
            {'id':'d3fend_D3-PHAM', 'metadata':{'type':'d3fend', 'd3fend_id':'D3-PHAM'}},
            {'id':'d3fend_D3-CAA', 'metadata':{'type':'d3fend', 'd3fend_id':'D3-CAA'}}]
    assert [row['id'] for row in filter_documents(rows, excluded_ids())] == ['playbook','d3fend_D3-CAA']


@pytest.mark.parametrize('content', [
    '{bad json',
    json.dumps({'schema_version':1,'scope':'soc-lab','groups':[{'ids':['D3-CAA','D3-CAA']}]}),
    json.dumps({'schema_version':1,'scope':'soc-lab','groups':[{'ids':['../../outside']}]}),
])
def test_invalid_scope_policy_fails_closed(tmp_path, content):
    path = tmp_path / 'policy.json'
    path.write_text(content, encoding='utf-8')
    with pytest.raises(ValueError, match='D3FEND'):
        excluded_ids(path)


def test_index_pruning_removes_only_matching_d3fend_records(tmp_path):
    client = chromadb.PersistentClient(path=str(tmp_path / 'chroma'),
                                      settings=chromadb.Settings(anonymized_telemetry=False))
    collection = client.create_collection('policy_test')
    collection.add(ids=['d3fend_D3-PHAM','d3fend_D3-CAA','playbook'],
                   documents=['physical','network','response'], embeddings=[[1.0,0.0]]*3,
                   metadatas=[{'type':'d3fend','d3fend_id':'D3-PHAM'},
                              {'type':'d3fend','d3fend_id':'D3-CAA'}, {'type':'playbooks'}])
    assert remove_excluded_from_collection(collection, excluded_ids()) == 1
    assert set(collection.get(include=[])['ids']) == {'d3fend_D3-CAA','playbook'}
    assert remove_excluded_from_collection(collection, excluded_ids()) == 0
