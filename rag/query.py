"""
Truy van ChromaDB de lay tai lieu lien quan (RAG retrieval).
Ho tro Smart Retrieval:
- Exact match metadata khi co CVE ID hoac MITRE Tech ID trong cau hoi.
- Loc giam noise tu kho CVE khi cau hoi khong lien quan CVE.
"""
import re
import math
import logging
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from collections import Counter
from pathlib import Path
import chromadb

from common.config import CHROMA_PATH, EMBEDDING_MODEL, CHROMA_COLLECTION_NAME
from rag.d3fend_search_index import get_search_index, keyword_tokens, storage_revision

COLLECTION_NAME = CHROMA_COLLECTION_NAME

_client = None
_collection = None
_embedder = None
_embedder_error = None
_collection_lock = threading.RLock()
_embedder_lock = threading.RLock()
_collection_path = None
_collection_revision = None
_query_vectors = ContextVar('rag_query_vectors', default=None)

logger = logging.getLogger(__name__)

# Tu khoa cho thay cau hoi co the lien quan den CVE/lo hong
CVE_KEYWORDS = ["cve", "vulnerability", "lỗ hổng", "lo hong", "exploit", "patch", "cvss", "clamav"]


def _get_collection():
    global _client, _collection, _collection_path, _collection_revision
    # Status, browsing and retrieval share one initialization. Chroma's process
    # registry can race when separate request threads construct clients together.
    with _collection_lock:
        if not (Path(CHROMA_PATH) / 'chroma.sqlite3').is_file():
            raise RuntimeError('Knowledge database is not initialized; run rag.ingest during setup')
        path = str(Path(CHROMA_PATH).resolve())
        if _client is None or _collection_path != path:
            _client = chromadb.PersistentClient(path=CHROMA_PATH,
                settings=chromadb.Settings(anonymized_telemetry=False))
            _collection = None
            _collection_path = path
        revision = storage_revision(CHROMA_PATH, str(_collection.id)) if _collection is not None else None
        if (_collection is None or getattr(_collection, 'name', None) != COLLECTION_NAME or
                revision is None):
            _collection = _client.get_collection(name=COLLECTION_NAME)
            revision = storage_revision(CHROMA_PATH, str(_collection.id))
        # If the pinned Chroma revision cannot be read, searches stay available;
        # the derived cache fails closed and falls back to uncached reads.
        _collection_revision = revision
        return _collection


class _EmbedderWrapper:
    def __init__(self):
        try:
            from sentence_transformers import SentenceTransformer
            # Runtime retrieval is offline. Download/cache models explicitly during setup/ingest.
            self._st = SentenceTransformer(EMBEDDING_MODEL,local_files_only=True)
        except Exception as exc:
            raise RuntimeError(f"Could not load configured embedding model {EMBEDDING_MODEL}: {exc}") from exc

    def encode(self, texts):
        encoded = self._st.encode(texts)
        return encoded.tolist() if hasattr(encoded, "tolist") else encoded


def _get_embedder():
    global _embedder, _embedder_error
    if _embedder is None:
        with _embedder_lock:
            if _embedder is None:
                try:
                    _embedder = _EmbedderWrapper()
                    _embedder_error = None
                except Exception as exc:
                    _embedder_error = str(exc)
                    raise
    return _embedder


@contextmanager
def shared_query_vectors():
    """Reuse embeddings only within one retrieval request, never across incidents."""
    token = _query_vectors.set({})
    try:
        yield
    finally:
        _query_vectors.reset(token)


def _query_embedding(query):
    cache = _query_vectors.get()
    if cache is not None and query in cache:
        return cache[query]
    result = _get_embedder().encode(query)
    if cache is not None:
        cache[query] = result
    return result


def prewarm_retrieval():
    """Prepare local embedding and derived D3FEND indexes without blocking startup."""
    for prepare in (_get_embedder, lambda: get_search_index(_get_collection(), CHROMA_PATH)):
        try:
            prepare()
        except Exception:
            logger.warning('RAG prewarm unavailable; retrieval can retry later', exc_info=True)


def embedding_status() -> dict:
    return {
        "initialized": _embedder is not None or _embedder_error is not None,
        "available": _embedder is not None if _embedder_error is not None or _embedder is not None else None,
        "model": EMBEDDING_MODEL,
        "error": _embedder_error,
    }


def smart_retrieve(query: str, top_k: int | None = 5, doc_type: str = None, *, strict_corpus=False) -> dict:
    """
    Truy van thong minh da tang (Hybrid Exact + Semantic):
    1. Kiem tra CVE ID (CVE-YYYY-NNNNN): neu co -> tim exact theo cve_id metadata.
    2. Kiem tra MITRE Tech ID (T1xxx hoặc T1xxx.xxx): neu co -> uu tien loc mitre.
    3. Neu khong co tu khoa CVE: loai bo type='cve' khoi pool tim kiem de chong pollution.
    4. Semantic search cho phan con lai.
    
    Tra ve dict: {
        "documents": [...],
        "metadatas": [...],
        "distances": [...],
        "ids": [...]
    }
    """
    try:
        collection = _get_collection()
        # The V2 caller selects one corpus. An exact hit can answer without an embedding.
        embedder = None if strict_corpus else _get_embedder()

        count = (len(collection.get(where={'type': doc_type}, include=[])['ids'])
                 if top_k is None and doc_type else collection.count())
        if count == 0:
            logger.warning("[RAG] Collection '%s' is empty. Run 'python -m rag.ingest' first.", COLLECTION_NAME)
            return {"documents": [], "metadatas": [], "distances": [], "ids": []}

        effective_top_k = count if top_k is None else min(top_k, count)

        retrieved_docs = []
        retrieved_metas = []
        retrieved_dists = []
        retrieved_ids = []
        seen_ids = set()

        query_lower = query.lower()

        # 1. Kiem tra CVE ID
        cve_match = re.search(r"\b(CVE-\d{4}-\d{4,7})\b", query, re.IGNORECASE)
        if cve_match and (not strict_corpus or doc_type == "cve"):
            cve_id = cve_match.group(1).upper()
            try:
                exact_cve = collection.get(
                    where={"$and": [{"type": doc_type}, {"cve_id": cve_id}]} if strict_corpus else {"cve_id": cve_id},
                    **({"limit": effective_top_k} if strict_corpus else {}),
                    include=["documents", "metadatas"]
                )
                if exact_cve and exact_cve["ids"]:
                    for cid, doc, meta in zip(exact_cve["ids"], exact_cve["documents"], exact_cve["metadatas"]):
                        if cid not in seen_ids:
                            seen_ids.add(cid)
                            retrieved_ids.append(cid)
                            retrieved_docs.append(doc)
                            retrieved_metas.append(meta)
                            retrieved_dists.append(0.0)  # exact match distance = 0.0
            except Exception as e:
                logger.debug("Exact CVE lookup error: %s", e)

        # D3FEND has its own identifiers and corpus, distinct from ATT&CK.
        d3fend_match = re.search(r"\b(D3-[A-Z0-9]+)\b", query, re.IGNORECASE)
        if d3fend_match and doc_type in (None, "d3fend") and len(retrieved_ids) < effective_top_k:
            d3fend_id = d3fend_match.group(1).upper()
            try:
                exact_d3fend = collection.get(
                    where={"$and": [{"type": "d3fend"}, {"d3fend_id": d3fend_id}]},
                    limit=effective_top_k, include=["documents", "metadatas"])
                for cid, doc, meta in zip(exact_d3fend["ids"], exact_d3fend["documents"], exact_d3fend["metadatas"]):
                    if cid not in seen_ids and len(retrieved_ids) < effective_top_k:
                        seen_ids.add(cid)
                        retrieved_ids.append(cid)
                        retrieved_docs.append(doc)
                        retrieved_metas.append(meta)
                        retrieved_dists.append(0.0)
            except Exception as e:
                logger.debug("Exact D3FEND ID lookup error: %s", e)

        # 2. Kiem tra MITRE Tech ID
        tech_match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", query, re.IGNORECASE)
        if tech_match and len(retrieved_ids) < effective_top_k and (not strict_corpus or doc_type == "mitre"):
            tech_id = tech_match.group(1).upper()
            try:
                exact_tech = collection.get(
                    where={"$and": [{"type": doc_type}, {"tech_id": tech_id}]} if strict_corpus else {"tech_id": tech_id},
                    **({"limit": effective_top_k} if strict_corpus else {}),
                    include=["documents", "metadatas"]
                )
                if exact_tech and exact_tech["ids"]:
                    for cid, doc, meta in zip(exact_tech["ids"], exact_tech["documents"], exact_tech["metadatas"]):
                        if cid not in seen_ids and len(retrieved_ids) < effective_top_k:
                            seen_ids.add(cid)
                            retrieved_ids.append(cid)
                            retrieved_docs.append(doc)
                            retrieved_metas.append(meta)
                            retrieved_dists.append(0.0)
            except Exception as e:
                logger.debug("Exact Tech ID lookup error: %s", e)

        # 3. Neu da du top_k ket qua tu exact lookup -> return ngay
        if len(retrieved_ids) >= effective_top_k or (strict_corpus and retrieved_ids and top_k is not None):
            return {
                "documents": retrieved_docs[:effective_top_k],
                "metadatas": retrieved_metas[:effective_top_k],
                "distances": retrieved_dists[:effective_top_k],
                "ids": retrieved_ids[:effective_top_k]
            }

        # 4. Semantic Search bo sung
        needed = effective_top_k - len(retrieved_ids)
        query_embedding = _query_embedding(query)

        where_filter = None
        if doc_type:
            where_filter = {"type": doc_type}
        elif cve_match or any(kw in query_lower for kw in ["cve", "lỗ hổng", "lo hong", "vulnerability", "cvss"]):
            where_filter = {"type": "cve"}
        elif not any(kw in query_lower for kw in CVE_KEYWORDS):
            # Khong co tu khoa CVE -> loai bo CVE khoi search pool de tranh lam loang
            where_filter = {"type": {"$ne": "cve"}}

        try:
            sem_results = collection.query(
                query_embeddings=[query_embedding],
                n_results=min(effective_top_k * 2, count),
                where=where_filter,
                include=["documents", "metadatas", "distances"]
            )
            s_docs = sem_results.get("documents", [[]])[0]
            s_metas = sem_results.get("metadatas", [[]])[0]
            s_dists = sem_results.get("distances", [[]])[0]
            s_ids = sem_results.get("ids", [[]])[0]

            for cid, doc, meta, dist in zip(s_ids, s_docs, s_metas, s_dists):
                if cid not in seen_ids:
                    seen_ids.add(cid)
                    retrieved_ids.append(cid)
                    retrieved_docs.append(doc)
                    retrieved_metas.append(meta)
                    retrieved_dists.append(dist)
                if len(retrieved_ids) >= effective_top_k:
                    break
        except Exception as e:
            raise RuntimeError(f"Semantic query failed: {e}") from e

        return {
            "documents": retrieved_docs[:effective_top_k],
            "metadatas": retrieved_metas[:effective_top_k],
            "distances": retrieved_dists[:effective_top_k],
            "ids": retrieved_ids[:effective_top_k]
        }

    except Exception as exc:
        logger.error("[RAG] retrieval failed (%s); inspect service health", type(exc).__name__)
        return {"documents": [], "metadatas": [], "distances": [], "ids": [], "error": str(exc)}


def d3fend_related_to_attack(query: str, attack_ids: list[str], top_k: int | None = 8) -> dict:
    """Rank D3FEND entries with indexed MITRE-inferred links to the given ATT&CK IDs.

    This works for any ATT&CK ID in the indexed corpus. A mapping is only a
    retrieval hint; it does not prove a defense applies to a particular event.
    """
    empty = {"documents": [], "metadatas": [], "distances": [], "ids": []}
    ids = sorted({str(value).upper() for value in attack_ids
                  if re.fullmatch(r'T\d{4}(?:\.\d{3})?', str(value).upper())})
    if not ids:
        return empty
    try:
        collection = _get_collection()
        matches = {}
        index = get_search_index(collection, CHROMA_PATH)
        if index is not None:
            for attack_id in ids:
                for defense_id in index['relations'].get(attack_id, []):
                    matches.setdefault(defense_id, set()).add(attack_id)
        else:
            # Fail closed to the original read path if index freshness is uncertain.
            for attack_id in ids:
                found = collection.get(where={'type': 'd3fend'}, where_document={'$contains': attack_id},
                                       include=['documents', 'metadatas'])
                pattern = re.compile(r'^- MITRE ATT&CK [^\n]*?\b' + re.escape(attack_id) + r'(?=\s|\||$)', re.M)
                for doc, meta in zip(found.get('documents', []), found.get('metadatas', [])):
                    if isinstance(meta, dict) and meta.get('d3fend_id') and pattern.search(doc or ''):
                        matches.setdefault(meta['d3fend_id'], set()).add(attack_id)
        if not matches:
            return empty
        ranked = collection.query(query_embeddings=[_query_embedding(query)],
            n_results=len(matches) if top_k is None else min(top_k, len(matches)),
            where={'$and': [{'type': 'd3fend'}, {'d3fend_id': {'$in': list(matches)}}]},
            include=['documents', 'metadatas', 'distances'])
        metadata = [{**(meta or {}), 'matched_attack_ids': sorted(matches.get((meta or {}).get('d3fend_id'), set()))}
                    for meta in ranked.get('metadatas', [[]])[0]]
        return {'documents': ranked.get('documents', [[]])[0], 'metadatas': metadata,
                'distances': ranked.get('distances', [[]])[0], 'ids': ranked.get('ids', [[]])[0]}
    except Exception:
        logger.warning('D3FEND ATT&CK mapping lookup unavailable', exc_info=True)
        return empty


def _keyword_tokens(text):
    return keyword_tokens(text)


def keyword_d3fend(query: str, top_k: int = 32) -> dict:
    """Rank indexed titles/definitions by BM25; scores are not probabilities.

    Keyword retrieval complements vector retrieval, especially for exact words.
    The returned documents are the full, unchanged D3FEND source records.
    """
    empty = {'documents': [], 'metadatas': [], 'distances': [], 'ids': []}
    terms = set(_keyword_tokens(query))
    if not terms or top_k < 1:
        return empty
    try:
        collection = _get_collection()
        index = get_search_index(collection, CHROMA_PATH)
        if index is not None:
            docs = [(row['id'], row['counts'], row['length']) for row in index['rows']]
            document_frequency = index['document_frequency']
        else:
            # Preserve the uncached path when no stable corpus revision exists.
            entries = collection.get(where={'type': 'd3fend'}, include=['metadatas'])
            docs = []
            for item_id, meta in zip(entries.get('ids', []), entries.get('metadatas', [])):
                if not isinstance(meta, dict):
                    continue
                title = str(meta.get('title_en') or meta.get('title') or '')
                tokens = _keyword_tokens((title + ' ') * 2 + str(meta.get('search_summary') or ''))
                if tokens:
                    docs.append((item_id, Counter(tokens), len(tokens)))
            document_frequency = Counter(term for _, counts, _ in docs for term in counts if term in terms)
        if not docs:
            return empty
        avg_len = sum(length for _, _, length in docs) / len(docs)
        ranked = []
        for item_id, frequencies, length in docs:
            score = sum(math.log(1 + (len(docs) - document_frequency.get(term, 0) + 0.5) /
                                 (document_frequency.get(term, 0) + 0.5)) *
                        frequencies.get(term, 0) * 2.2 /
                        (frequencies.get(term, 0) + 1.2 * (0.25 + 0.75 * length / avg_len))
                        for term in terms if frequencies.get(term, 0))
            if score > 0:
                ranked.append((score, item_id))
        ranked.sort(key=lambda item: (-item[0], item[1]))
        ranked = ranked[:top_k]
        if not ranked:
            return empty
        found = collection.get(ids=[item_id for _, item_id in ranked], include=['documents', 'metadatas'])
        by_id = {item_id: (doc, meta) for item_id, doc, meta in
                 zip(found.get('ids', []), found.get('documents', []), found.get('metadatas', []))}
        ordered = [(score, item_id, *by_id[item_id]) for score, item_id in ranked if item_id in by_id]
        return {'ids': [item_id for _, item_id, _, _ in ordered],
                'documents': [doc for _, _, doc, _ in ordered],
                'metadatas': [meta for _, _, _, meta in ordered],
                'scores': [score for score, _, _, _ in ordered]}
    except Exception:
        logger.warning('D3FEND keyword lookup unavailable', exc_info=True)
        return empty


def retrieve(query: str, top_k: int = 3, doc_type: str = None):
    """
    Tim top_k tai lieu lien quan nhat toi `query`.
    doc_type: loc theo metadata "type" (vd: "policies", "playbooks", "mitre", "cve").
    """
    res = smart_retrieve(query, top_k=top_k, doc_type=doc_type)
    if res.get("error"):
        raise RuntimeError(f"Knowledge retrieval failed: {res['error']}")
    docs = res.get("documents", [])
    metas = res.get("metadatas", [])
    return [{"text": d, "metadata": m} for d, m in zip(docs, metas)]


def format_context(docs) -> str:
    """Dinh dang danh sach tai lieu thanh khoi text de dua vao prompt."""
    blocks = []
    for i, d in enumerate(docs, start=1):
        source = d["metadata"].get("source", f"doc_{i}")
        blocks.append(f"[DOCUMENT {i} - {source}]\n{d['text']}")
    return "\n\n".join(blocks) if blocks else "(No relevant documents found in knowledge base.)"


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    test_query = "CVE-2023-20198 là lỗ hổng gì?"
    result_docs = retrieve(test_query, top_k=3)
    print("Test CVE query:")
    print(format_context(result_docs))
