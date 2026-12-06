"""
Nap toan bo tai lieu trong rag/documents/<type>/*.txt|*.md vao ChromaDB.
Su dung chunking theo loai tai lieu:
  - CVE      : 1 file = 1 chunk (ngan, ~100 tu, giu nguyen)
  - MITRE    : chunk theo section (Tactic/Description/Detection/Mitigation)
  - Playbooks: chunk theo section (TRIGGER/INVESTIGATION/RESPONSE/ESCALATION)
  - Policies : chunk theo section (phan tach bang dong trong)
  - Other    : chunk theo doan van (500 tu, overlap 50 tu)

Chay: python -m rag.ingest
"""
import argparse
import csv
import gzip
import hashlib
import json
import os
import re
import glob
import chromadb
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote
from sentence_transformers import SentenceTransformer

from common.config import CHROMA_PATH, EMBEDDING_MODEL, CHROMA_COLLECTION_NAME
from rag.d3fend_policy import excluded_ids, filter_documents, remove_excluded_from_collection

DOCS_ROOT = os.path.join(os.path.dirname(__file__), "documents")
COLLECTION_NAME = CHROMA_COLLECTION_NAME
D3FEND_VERSION = "1.6.0"
D3FEND_FILENAME = f"d3fend-{D3FEND_VERSION}.csv"
D3FEND_SOURCE = f"https://d3fend.mitre.org/ontologies/d3fend/{D3FEND_VERSION}/d3fend.csv"
D3FEND_ONTOLOGY_FILE = f"d3fend-{D3FEND_VERSION}.json.gz"
D3FEND_MAPPINGS_FILE = f"d3fend-full-mappings-{D3FEND_VERSION}.csv.gz"
D3FEND_ONTOLOGY_SOURCE = f"https://d3fend.mitre.org/ontologies/d3fend/{D3FEND_VERSION}/d3fend.json"
D3FEND_MAPPINGS_SOURCE = f"https://d3fend.mitre.org/ontologies/d3fend/{D3FEND_VERSION}/d3fend-full-mappings.csv"
D3FEND_EMBEDDING_PROFILE = 'title-definition-v1'

# ─── Chunking config per doc type ─────────────────────────────────────────────
# CVE files are short (~100-120 words) — keep as single chunk
CVE_MAX_WORDS = 400   # if under this, don't split

# Section headers that trigger a new chunk
MITRE_SECTION_PATTERNS = re.compile(
    r"^(Description:|Sub-techniques:|Detection:|Mitigation:|Tactic:|Platform:)",
    re.MULTILINE
)
PLAYBOOK_SECTION_PATTERNS = re.compile(
    r"^(TRIGGER:|INVESTIGATION:|RESPONSE:|ESCALATION:|NAME:|PLAYBOOK ID:)",
    re.MULTILINE
)
POLICY_SECTION_PATTERNS = re.compile(
    r"^([A-Z][A-Z ]{2,}:$|#{1,3} )",   # ALL-CAPS label lines or markdown headers
    re.MULTILINE
)

# Fallback chunk config for misc docs
FALLBACK_CHUNK_WORDS   = 300
FALLBACK_OVERLAP_WORDS = 40


# ─── Chunking functions ────────────────────────────────────────────────────────

def _word_count(text: str) -> int:
    return len(text.split())


def chunk_by_section(text: str, pattern: re.Pattern,
                     min_words: int = 30) -> list[str]:
    """
    Split text at every match of `pattern`. Each resulting section is
    kept as its own chunk. Sections below min_words are merged with
    the previous section to avoid tiny embeddings.
    """
    parts = pattern.split(text)
    # pattern.split() returns [before, sep1, body1, sep2, body2, ...]
    # Reassemble: prepend separator to its body
    chunks = []
    i = 0
    # First part may be empty header before any section marker
    preamble = parts[0].strip()
    if preamble:
        chunks.append(preamble)
    i = 1
    while i + 1 < len(parts):
        header = parts[i].strip()
        body   = parts[i + 1].strip()
        chunk  = f"{header}\n{body}" if body else header
        if chunks and _word_count(chunk) < min_words:
            # Merge tiny chunks into previous
            chunks[-1] = chunks[-1] + "\n\n" + chunk
        else:
            chunks.append(chunk)
        i += 2

    # If the split produced only 1 chunk (no sections found), return as-is
    return [c for c in chunks if c.strip()]


def chunk_fallback(text: str,
                   chunk_words: int = FALLBACK_CHUNK_WORDS,
                   overlap_words: int = FALLBACK_OVERLAP_WORDS) -> list[str]:
    """Split text into overlapping word-count chunks."""
    words = text.split()
    if len(words) <= chunk_words:
        return [text]
    chunks = []
    start = 0
    while start < len(words):
        end = start + chunk_words
        chunks.append(" ".join(words[start:end]))
        start += chunk_words - overlap_words
    return chunks


def chunk_document(text: str, doc_type: str) -> list[str]:
    """
    Return list of chunks for a document, based on its doc_type.
    Each chunk will become one embedding in ChromaDB.
    """
    text = text.strip()
    if not text:
        return []

    if doc_type == "cve":
        # CVE files are short — always 1 chunk
        return [text]

    elif doc_type == "mitre":
        chunks = chunk_by_section(text, MITRE_SECTION_PATTERNS, min_words=25)
        first_line = text.split("\n")[0].strip()
        prefix = f"[{first_line}]" if not first_line.startswith("[") else first_line
        enriched = []
        for i, chunk in enumerate(chunks):
            if chunk.startswith(prefix) or chunk.startswith(first_line):
                enriched.append(chunk)
            else:
                enriched.append(f"{prefix}\n\n{chunk}")
        return enriched if enriched else [text]

    elif doc_type == "playbooks":
        chunks = chunk_by_section(text, PLAYBOOK_SECTION_PATTERNS, min_words=30)
        first_line = text.split("\n")[0].strip()
        prefix = f"[{first_line}]" if not first_line.startswith("[") else first_line
        enriched = []
        for i, chunk in enumerate(chunks):
            if chunk.startswith(prefix) or chunk.startswith(first_line):
                enriched.append(chunk)
            else:
                enriched.append(f"{prefix}\n\n{chunk}")
        return enriched if enriched else [text]

    elif doc_type == "policies":
        # Chunk at blank-line-separated major sections (double newline)
        sections = re.split(r"\n{2,}", text)
        # Merge small sections
        chunks = []
        buf = ""
        for sec in sections:
            sec = sec.strip()
            if not sec:
                continue
            candidate = (buf + "\n\n" + sec).strip() if buf else sec
            if _word_count(candidate) < FALLBACK_CHUNK_WORDS:
                buf = candidate
            else:
                if buf:
                    chunks.append(buf)
                buf = sec
        if buf:
            chunks.append(buf)
        return chunks if chunks else [text]

    else:
        # Generic fallback: word-count based sliding window
        return chunk_fallback(text)


# ─── Document loading ─────────────────────────────────────────────────────────

def load_d3fend_vietnamese_labels(directory: Path) -> dict:
    """Load the supplied partial translation without modifying MITRE's ontology."""
    path = directory / 'vi' / 'labels_vi.json'
    if not path.exists():
        return {}
    with path.open(encoding='utf-8') as source:
        data = json.load(source)
    labels = data.get('labels') if isinstance(data, dict) else None
    if not isinstance(labels, dict):
        raise ValueError('Invalid D3FEND Vietnamese label index')
    for uri, entry in labels.items():
        if (not isinstance(uri, str) or not uri.startswith('http://d3fend.mitre.org/ontologies/d3fend.owl#')
                or not isinstance(entry, dict)
                or not all(isinstance(entry.get(k), str) and entry[k].strip() for k in ('en', 'vi'))):
            raise ValueError('Invalid D3FEND Vietnamese label entry')
    return labels


def load_d3fend_supplemental_titles(directory: Path) -> dict:
    """Load separately maintained translations without changing the supplied archive."""
    path = directory / 'vi' / 'titles_supplement_vi.json'
    if not path.exists():
        return {}
    with path.open(encoding='utf-8') as source:
        data = json.load(source)
    titles = data.get('titles') if isinstance(data, dict) else None
    if not isinstance(titles, dict) or data.get('version') != D3FEND_VERSION:
        raise ValueError('Invalid D3FEND supplemental title index')
    for technique_id, entry in titles.items():
        if (not re.fullmatch(r'D3-[A-Z0-9]+', technique_id) or not isinstance(entry, dict)
                or not all(isinstance(entry.get(k), str) and entry[k].strip() for k in ('en', 'vi'))):
            raise ValueError('Invalid D3FEND supplemental title entry')
    return titles


def load_d3fend_vietnamese_definitions(directory: Path) -> dict:
    """Load machine translations with hashes of the exact English source."""
    path = directory / 'vi' / 'definitions_vi.json'
    if not path.exists():
        return {}
    with path.open(encoding='utf-8') as source:
        data = json.load(source)
    definitions = data.get('definitions') if isinstance(data, dict) else None
    if not isinstance(definitions, dict) or data.get('version') != D3FEND_VERSION:
        raise ValueError('Invalid D3FEND Vietnamese definition index')
    for technique_id, entry in definitions.items():
        if (not re.fullmatch(r'D3-[A-Z0-9]+', technique_id) or not isinstance(entry, dict)
                or not isinstance(entry.get('text'), str) or not entry['text'].strip()
                or not re.fullmatch(r'[0-9a-f]{64}', str(entry.get('source_sha256') or ''))):
            raise ValueError('Invalid D3FEND Vietnamese definition entry')
    return definitions


def load_d3fend_documents(root=DOCS_ROOT) -> list[dict]:
    """Index MITRE's matrix techniques with ontology articles and inferred mappings."""
    directory = Path(root) / "d3fend"
    path = directory / D3FEND_FILENAME
    if not path.exists():
        return []
    fields = ("ID", "D3FEND Tactic", "D3FEND Technique",
              "D3FEND Technique Level 0", "D3FEND Technique Level 1", "Definition")
    rows, seen = [], set()
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if not set(fields).issubset(reader.fieldnames or []):
            raise ValueError(f"Unsupported D3FEND CSV format: {path}")
        for row in reader:
            technique_id = row["ID"].strip().upper()
            levels = [row[field].strip() for field in fields[2:5] if row[field].strip()]
            if not re.fullmatch(r"D3-[A-Z0-9]+", technique_id) or not levels or technique_id in seen:
                raise ValueError(f"Invalid or duplicate D3FEND entry: {technique_id!r}")
            seen.add(technique_id)
            rows.append((technique_id, levels, row))
    if not rows:
        raise ValueError(f"D3FEND CSV is empty: {path}")

    with gzip.open(directory / D3FEND_ONTOLOGY_FILE, 'rt', encoding='utf-8') as source:
        ontology = json.load(source)
    nodes = ontology.get('@graph')
    if not isinstance(nodes, list):
        raise ValueError('D3FEND ontology is missing its JSON-LD graph')
    by_id, by_uri = {}, {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        uri = node.get('@id')
        if uri:
            by_uri[uri] = node
        technique_id = node.get('d3f:d3fend-id')
        if technique_id in seen:
            if technique_id in by_id:
                raise ValueError(f'Duplicate ontology ID: {technique_id}')
            by_id[technique_id] = node
    missing = seen - by_id.keys()
    if missing:
        raise ValueError(f'D3FEND ontology is missing {len(missing)} matrix techniques')
    uri_to_id = {node['@id'].removeprefix('d3f:'): key for key, node in by_id.items()}
    vi_labels = load_d3fend_vietnamese_labels(directory)
    vi_supplement = load_d3fend_supplemental_titles(directory)
    if set(vi_supplement) - seen:
        raise ValueError('D3FEND supplemental titles contain unknown technique IDs')
    vi_definitions = load_d3fend_vietnamese_definitions(directory)

    # def_tech identifies the actual defensive technique. The query label can
    # name a parent, so do not misattribute a mapping to that parent.
    mappings = defaultdict(lambda: defaultdict(set))
    frameworks = {'ATTACKEnterpriseTechnique': 'MITRE ATT&CK Enterprise',
                  'ATTACKICSTechnique': 'MITRE ATT&CK ICS', 'SPARTATechnique': 'SPARTA'}
    with gzip.open(directory / D3FEND_MAPPINGS_FILE, 'rt', encoding='utf-8-sig', newline='') as source:
        reader = csv.DictReader(source)
        required = {'def_tech', 'off_tech_id', 'off_tech_label', 'framework_root_iri',
                    'def_artifact_rel_label', 'def_artifact_label', 'off_artifact_rel_label', 'off_artifact_label'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError('Unsupported D3FEND mappings format')
        for row in reader:
            defense = uri_to_id.get(row['def_tech'].rsplit('#', 1)[-1])
            framework = frameworks.get(row['framework_root_iri'].rsplit('#', 1)[-1])
            offensive_id = row['off_tech_id'].strip()
            if not defense or not framework or not offensive_id:
                continue
            key = (framework, offensive_id, row['off_tech_label'].strip())
            relation = (f"defense {row['def_artifact_rel_label']} {row['def_artifact_label']}; "
                        f"offense {row['off_artifact_rel_label']} {row['off_artifact_label']}")
            mappings[defense][key].add(relation)

    docs = []
    for technique_id, levels, row in rows:
        node = by_id[technique_id]
        tactic = row['D3FEND Tactic'].strip()
        definition = str(node.get('d3f:definition') or row['Definition'] or '').strip()
        def_translation = vi_definitions.get(technique_id)
        if (def_translation and def_translation['source_sha256'] !=
                hashlib.sha256(definition.encode('utf-8')).hexdigest()):
            raise ValueError(f'D3FEND translated definition does not match the ontology: {technique_id}')
        definition_vi = def_translation['text'] if def_translation else ''
        article = str(node.get('d3f:kb-article') or '').strip()
        uri = node.get('@id', '')
        title_en = levels[-1]
        full_uri = 'http://d3fend.mitre.org/ontologies/d3fend.owl#' + uri.removeprefix('d3f:')
        translation = vi_labels.get(full_uri)
        if translation and (translation['en'] != node.get('rdfs:label') or translation['en'] != title_en):
            raise ValueError(f'D3FEND translated label does not match the ontology: {technique_id}')
        supplemental = vi_supplement.get(technique_id)
        if supplemental and (supplemental['en'] != node.get('rdfs:label') or supplemental['en'] != title_en):
            raise ValueError(f'D3FEND supplemental title does not match the ontology: {technique_id}')
        if translation and supplemental and translation['vi'] != supplemental['vi']:
            raise ValueError(f'D3FEND conflicting Vietnamese titles: {technique_id}')
        title_vi = (translation or supplemental or {}).get('vi', '')
        display_title = f'{title_vi} ({title_en})' if title_vi else title_en
        source_url = 'https://d3fend.mitre.org/technique/' + quote(uri, safe=':') + '/'
        label_note = ('Tên tiếng Việt từ bản dịch được cung cấp.' if translation else
                      'Tên tiếng Việt do SOC-AI bổ sung; cần đối chiếu bản gốc.' if supplemental else
                      'Tên chưa có trong bản dịch được cung cấp.')
        definition_note = ('Định nghĩa tiếng Việt được dịch tự động, cần đối chiếu bản gốc; bài viết vẫn bằng tiếng Anh.'
                           if definition_vi else 'Chưa có bản dịch định nghĩa; định nghĩa và bài viết bằng tiếng Anh.')
        language_note = label_note + ' ' + definition_note
        parts = [f"MITRE D3FEND {technique_id}: {display_title}", f"Ngôn ngữ: {language_note}", f"Tactic: {tactic}",
                 f"Technique hierarchy: {' > '.join(levels)}"]
        if definition_vi:
            parts.append(f"Định nghĩa tiếng Việt (dịch tự động): {definition_vi}")
        parts.extend([f"Definition: {definition}", f"Source: {source_url}"])
        if article:
            parts.append('MITRE knowledge-base article:\n' + article)
        references = node.get('d3f:kb-reference') or []
        if isinstance(references, dict):
            references = [references]
        links = []
        for ref in references if isinstance(references, list) else []:
            target = by_uri.get(ref.get('@id'), {}) if isinstance(ref, dict) else {}
            title = target.get('d3f:kb-reference-title') or target.get('rdfs:label') or ''
            url = target.get('d3f:has-link') or {}
            url = url.get('@value', '') if isinstance(url, dict) else str(url)
            if title or url:
                links.append(f'- {title}: {url}')
        if links:
            parts.append('MITRE reference sources:\n' + '\n'.join(links))
        related = mappings.get(technique_id, {})
        if related:
            lines = []
            for (framework, offensive_id, label), relations in sorted(related.items()):
                lines.append(f"- {framework} {offensive_id} {label} | " + ' | '.join(sorted(relations)[:2]))
            parts.append('MITRE inferred relationships via artifacts; experimental and not proof of effectiveness:\n' + '\n'.join(lines))
        parts.append('Reference guidance only; not incident evidence.')
        docs.append({'id': f'd3fend_{technique_id}', 'text': '\n\n'.join(parts), 'metadata': {
            'type': 'd3fend', 'source': D3FEND_ONTOLOGY_FILE, 'source_url': source_url,
            'version': D3FEND_VERSION, 'd3fend_id': technique_id, 'title': display_title,
            'title_en': title_en, 'title_vi': title_vi,
            'embedding_profile': D3FEND_EMBEDDING_PROFILE,
            # Short bilingual search text for keyword ranking; the complete
            # bilingual source and inferred relationships remain in document.
            'search_summary': ' '.join((title_en, title_vi, definition, definition_vi)),
            'translation_status': 'translated_label' if title_vi else 'untranslated',
            'definition_translation': 'machine' if definition_vi else 'untranslated',
            'tactic': tactic, 'has_article': bool(article), 'mapping_count': len(related),
            'chunk_idx': 0, 'chunk_total': 1,
        }})
    return docs


def embedding_text(document: dict) -> str:
    """Embed a compact D3FEND definition while retaining the complete source.

    The embedding model has a much smaller input window than some D3FEND
    articles. Embedding the entire article can silently discard the technique
    definition or drown it in unrelated mappings. Other corpora are unchanged.
    """
    text = str(document.get('text') or '')
    meta = document.get('metadata') or {}
    if meta.get('type') != 'd3fend':
        return text
    definition = re.search(r'^Definition:\s*(.*?)(?=^(?:Source:|MITRE knowledge-base article:|MITRE inferred relationships)|\Z)',
                           text, re.M | re.S)
    definition = re.sub(r'\s+', ' ', definition.group(1)).strip() if definition else ''
    # The English embedding model handles the original definition reliably;
    # the translated title helps Vietnamese queries. The source is not edited.
    return '\n'.join(part for part in (
        'Technique: ' + str(meta.get('title_en') or meta.get('title') or ''),
        'Definition: ' + definition[:900],
        'Vietnamese title: ' + str(meta.get('title_vi') or ''),
    ) if part)

def load_documents() -> list[dict]:
    """
    Read every .txt/.md file in rag/documents/<type>/, apply chunking,
    return list of dicts: {id, text, metadata}.
    """
    docs = []
    for type_dir in sorted(glob.glob(os.path.join(DOCS_ROOT, "*"))):
        if not os.path.isdir(type_dir):
            continue
        doc_type = os.path.basename(type_dir)
        file_count = 0
        chunk_count = 0

        for filepath in sorted(glob.glob(os.path.join(type_dir, "*"))):
            if not filepath.lower().endswith((".txt", ".md")):
                continue
            # Exclude README files — they are index docs, not knowledge docs
            if os.path.basename(filepath).lower() in ("readme.md", "readme.txt"):
                continue
            try:
                with open(filepath, encoding="utf-8") as f:
                    content = f.read().strip()
            except UnicodeDecodeError:
                print(f"  [SKIP] encoding error: {filepath}")
                continue
            if not content:
                continue

            chunks = chunk_document(content, doc_type)
            base_id = f"{doc_type}_{os.path.splitext(os.path.basename(filepath))[0]}"

            # Extract doc-type specific metadata
            extra_meta = {}
            if doc_type == "cve":
                cve_match = re.search(r"^CVE ID:\s*(CVE-\d{4}-\d{4,7})", content, re.MULTILINE)
                if not cve_match:
                    cve_match = re.search(r"^\[(CVE-\d{4}-\d{4,7})", content)
                if cve_match:
                    extra_meta["cve_id"] = cve_match.group(1).upper()
                
                sev_match = re.search(r"^Severity:\s*(\w+)(?:\s*\(CVSS:\s*([\d\.]+)\))?", content, re.MULTILINE)
                if sev_match:
                    extra_meta["severity"] = sev_match.group(1).upper()
                    if sev_match.group(2):
                        try:
                            extra_meta["cvss_score"] = float(sev_match.group(2))
                        except ValueError:
                            pass
                            
            elif doc_type == "mitre":
                tech_match = re.search(r"^(T\d{4}(?:\.\d{3})?)", os.path.splitext(os.path.basename(filepath))[0].replace("_", "."))
                if not tech_match:
                    tech_match = re.search(r"^(T\d{4}(?:\.\d{3})?)", content)
                if tech_match:
                    extra_meta["tech_id"] = tech_match.group(1)

            for i, chunk in enumerate(chunks):
                chunk_id = f"{base_id}__c{i}" if len(chunks) > 1 else base_id
                meta = {
                    "type":       doc_type,
                    "source":     os.path.basename(filepath),
                    "chunk_idx":  i,
                    "chunk_total": len(chunks),
                }
                meta.update(extra_meta)
                docs.append({
                    "id":   chunk_id,
                    "text": chunk,
                    "metadata": meta,
                })
            file_count += 1
            chunk_count += len(chunks)

        if file_count:
            avg = chunk_count / file_count
            print(f"  {doc_type:12s}: {file_count} files -> {chunk_count} chunks "
                  f"(avg {avg:.1f}/file)")
    docs.extend(load_d3fend_documents())
    return docs


# ─── Main ─────────────────────────────────────────────────────────────────────

def publish_d3fend_search_index(collection):
    """Persist derived search indexes; the Chroma documents remain authoritative."""
    try:
        from rag.d3fend_search_index import write_search_index
        count = write_search_index(collection, CHROMA_PATH)
        print(f"D3FEND keyword and ATT&CK relation index prepared for {count} techniques.")
    except Exception as exc:
        # Retrieval can rebuild the index in memory or use its original read path.
        print(f"D3FEND search index unavailable; retrieval will rebuild it: {type(exc).__name__}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Index SOC knowledge into ChromaDB.")
    parser.add_argument("--only", choices=["d3fend"], help="Upsert just the selected corpus without deleting other knowledge.")
    args = parser.parse_args(argv)
    print("Loading and chunking documents...")
    exclusions = excluded_ids()
    docs = load_d3fend_documents() if args.only == "d3fend" else load_documents()
    original_count = len(docs)
    docs = filter_documents(docs, exclusions)
    print(f"D3FEND techniques excluded for this lab: {original_count - len(docs)}")
    if not docs:
        if args.only == 'd3fend' and exclusions:
            client = chromadb.PersistentClient(path=CHROMA_PATH,
                settings=chromadb.Settings(anonymized_telemetry=False))
            collection = client.get_or_create_collection(name=COLLECTION_NAME)
            removed = remove_excluded_from_collection(collection, exclusions)
            print(f"Removed {removed} excluded D3FEND records from the existing index.")
            publish_d3fend_search_index(collection)
        print(f"No documents found in {DOCS_ROOT}.")
        return

    total_chunks = len(docs)
    print(f"\nTotal chunks to embed: {total_chunks}")
    print("Creating embeddings (this may take a few minutes)...")

    embedder   = SentenceTransformer(EMBEDDING_MODEL)
    embeddings = embedder.encode(
        [embedding_text(d) for d in docs],
        batch_size=64,
        show_progress_bar=True,
    ).tolist()

    client = chromadb.PersistentClient(
        path=CHROMA_PATH,
        settings=chromadb.Settings(anonymized_telemetry=False),
    )
    if args.only:
        collection = client.get_or_create_collection(name=COLLECTION_NAME)
    else:
        if any(collection.name == COLLECTION_NAME for collection in client.list_collections()):
            client.delete_collection(name=COLLECTION_NAME)
        collection = client.create_collection(name=COLLECTION_NAME)

    # Upsert in batches of 500 to avoid memory issues
    batch_size = 500
    for start in range(0, total_chunks, batch_size):
        batch = docs[start:start + batch_size]
        collection.upsert(
            ids=[d["id"] for d in batch],
            documents=[d["text"] for d in batch],
            embeddings=embeddings[start:start + batch_size],
            metadatas=[d["metadata"] for d in batch],
        )
    if args.only == 'd3fend':
        removed = remove_excluded_from_collection(collection, exclusions)
        print(f"Removed {removed} excluded D3FEND records from the existing index.")
    # A query makes the asynchronously built HNSW index available before this process exits.
    collection.query(query_embeddings=[embeddings[0]], n_results=1)
    publish_d3fend_search_index(collection)
    final_count = collection.count()
    print(f"\nDone. ChromaDB collection '{COLLECTION_NAME}' now has {final_count} chunks.")
    print(f"Path: {CHROMA_PATH}")


if __name__ == "__main__":
    main()
