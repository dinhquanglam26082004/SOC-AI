"""
Doc cau hinh tu file .env va quan ly registry model AI cho he thong SOC-AI.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=_ENV_PATH)

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")

# ─── Registry cac model duoc ho tro ────────────────────────────────────────
AVAILABLE_MODELS: dict[str, str] = {
    "redsage_8b_dpo": "hf.co/mradermacher/RedSage-Qwen3-8B-DPO-GGUF:Q4_K_M",
    "foundation_sec_1_1_8b": "foundation-sec:8b",
    "qwen3_8b": "qwen3:8b",
    "qwen3": "qwen3:8b",
}

AGENT_MODEL = os.getenv("AGENT_MODEL", "hf.co/mradermacher/RedSage-Qwen3-8B-DPO-GGUF:Q4_K_M")
DEFAULT_MODEL_ALIAS = "redsage_8b_dpo"


def resolve_model(alias: str) -> str:
    """Tra ve ten model Ollama chinh xac tu alias."""
    if alias in AVAILABLE_MODELS:
        return AVAILABLE_MODELS[alias]
    return alias


_alias_env = os.getenv("OLLAMA_MODEL_ALIAS", "")
_model_env = os.getenv("OLLAMA_MODEL", "")

if _alias_env and _alias_env in AVAILABLE_MODELS:
    OLLAMA_MODEL = resolve_model(_alias_env)
elif _model_env:
    OLLAMA_MODEL = _model_env
else:
    OLLAMA_MODEL = resolve_model(DEFAULT_MODEL_ALIAS)

# Timeout config (mac dinh 600s)
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "600"))

# ChromaDB Config
_REPO_ROOT = Path(__file__).resolve().parent.parent
_chroma_raw = os.getenv("CHROMA_PATH", "")
CHROMA_PATH = (
    str(Path(_chroma_raw).resolve())
    if _chroma_raw and Path(_chroma_raw).is_absolute()
    else str(_REPO_ROOT / "rag" / "chroma_db")
)

CHROMA_COLLECTION_NAME = os.getenv("CHROMA_COLLECTION_NAME", "soc_knowledge")
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
