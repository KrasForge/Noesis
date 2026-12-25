"""Sentence embeddings for other systems of the same owner (contract ``noesis-embeddings-v1``).

``POST /api/v1/embeddings`` turns texts into unit-length float32 vectors and stores or logs neither.
Only models running in this process are allowed; remote providers are refused.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import logging
import math
import os
import re
import struct
import threading
from typing import Annotated, Any

from pydantic import BaseModel, Field, StringConstraints

logger = logging.getLogger(__name__)

CONTRACT = "noesis-embeddings-v1"
PERMISSION = "embeddings:create"
MOST_TEXTS = 400
MOST_CHARACTERS = 2000
HASHING_DIMENSIONS = 384
DEFAULT_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
LOCAL_PROVIDERS: dict[str, str] = {
    "local": "semantic",
    "e5": "semantic",
    "bge-m3": "semantic",
    "hashing": "lexical",
}
_DEFAULT_MODELS: dict[str, str] = {
    "local": DEFAULT_MODEL,
    "e5": "intfloat/multilingual-e5-small",
    "bge-m3": "BAAI/bge-m3",
    "hashing": "hashing",
}
_TOKEN = re.compile(r"\w+", re.UNICODE)

_lock = threading.Lock()
_loaded: tuple[tuple[str, str], Any] | None = None


class EmbeddingError(Exception):
    def __init__(self, status: int, code: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(code)
        self.status = status
        self.detail: dict[str, Any] = {"code": code, **(extra or {})}


class EmbeddingRequest(BaseModel):
    texts: Annotated[
        list[Annotated[str, StringConstraints(max_length=MOST_CHARACTERS)]],
        Field(min_length=1, max_length=MOST_TEXTS),
    ]


def _settings() -> tuple[str, str]:
    provider = os.getenv("NOESIS_EMBEDDINGS_API_PROVIDER", "local").strip().lower()
    model = os.getenv("NOESIS_EMBEDDINGS_API_MODEL", "").strip() or _DEFAULT_MODELS.get(provider, "")
    return provider, model


def _normalise(values: list[float]) -> bytes:
    norm = math.sqrt(sum(v * v for v in values))
    if norm > 0.0:
        values = [v / norm for v in values]
    return struct.pack(f"<{len(values)}f", *values)


def _hash_vector(text: str, dimensions: int = HASHING_DIMENSIONS) -> bytes:
    tokens = _TOKEN.findall(text.lower()) or [text or " "]
    counts = [0.0] * dimensions
    for token in tokens:
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        raw = int.from_bytes(digest, "little")
        bucket = raw % dimensions
        sign = 1.0 if (raw >> 63) == 0 else -1.0
        counts[bucket] += sign
    if all(value == 0.0 for value in counts):
        digest = hashlib.blake2b(text.encode("utf-8"), digest_size=8).digest()
        counts[int.from_bytes(digest, "little") % dimensions] = 1.0
    return _normalise(counts)


def _load_sentence_transformer(model_name: str) -> Any:
    module = importlib.import_module("sentence_transformers")
    return module.SentenceTransformer(model_name)


def _encode_semantic(model: Any, texts: list[str]) -> tuple[int, list[bytes]]:
    encoded = model.encode(texts, normalize_embeddings=True)
    rows: list[bytes] = []
    dimensions = 0
    for vector in encoded:
        floats = [float(value) for value in vector]
        dimensions = len(floats)
        rows.append(_normalise(floats))
    return dimensions, rows


def embed_texts(texts: list[str]) -> dict[str, Any]:
    """Compute unit-length little-endian float32 embeddings for ``texts`` in-process."""
    global _loaded
    settings = _settings()
    provider, model = settings
    if provider not in LOCAL_PROVIDERS:
        raise EmbeddingError(503, "embeddings_provider_not_local")
    kind = LOCAL_PROVIDERS[provider]
    if provider == "hashing":
        vectors = [_hash_vector(text) for text in texts]
        return {
            "contract": CONTRACT,
            "model": model or "hashing",
            "kind": kind,
            "dimensions": HASHING_DIMENSIONS,
            "vectors": [base64.b64encode(raw).decode("ascii") for raw in vectors],
        }
    with _lock:
        try:
            if _loaded is None or _loaded[0] != settings:
                _loaded = (settings, _load_sentence_transformer(model))
            dimensions, vectors = _encode_semantic(_loaded[1], texts)
        except Exception as error:
            logger.warning("Embeddings are unavailable: %s", type(error).__name__)
            raise EmbeddingError(503, "embeddings_unavailable") from error
    if len(vectors) != len(texts) or dimensions <= 0:
        raise EmbeddingError(503, "embeddings_unavailable")
    return {
        "contract": CONTRACT,
        "model": model,
        "kind": kind,
        "dimensions": dimensions,
        "vectors": [base64.b64encode(raw).decode("ascii") for raw in vectors],
    }
