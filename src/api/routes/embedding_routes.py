"""Sentence embeddings for other systems of the same owner (contract ``noesis-embeddings-v1``).

``POST /api/v1/embeddings`` turns texts into vectors and keeps neither. Callers need an API key with
``embeddings:create``. The texts may be private notes, so only models that run in this process are used:
a provider that sends text to another company is refused, whatever ``EMBEDDING_PROVIDER`` says elsewhere.
"""

from __future__ import annotations

import base64
import logging
import os
import threading
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, StringConstraints

from src.api.auth.key_permissions import api_key_permissions

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/embeddings", tags=["embeddings"])

CONTRACT = "noesis-embeddings-v1"
PERMISSION = "embeddings:create"
MOST_TEXTS = 400
MOST_CHARACTERS = 2000
#: Knows more than 50 languages; the same story in two of them gets similar vectors.
DEFAULT_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
#: Providers that compute in this process. "hashing" compares words, not meaning, and is reported as such.
LOCAL = {"local": "semantic", "e5": "semantic", "bge-m3": "semantic", "hashing": "lexical"}

_lock = threading.Lock()
_loaded: tuple[tuple[str, str], Any] | None = None


class EmbeddingRequest(BaseModel):
    texts: Annotated[list[Annotated[str, StringConstraints(max_length=MOST_CHARACTERS)]],
                     Field(min_length=1, max_length=MOST_TEXTS)]


def _settings() -> tuple[str, str]:
    provider = os.getenv("NOESIS_EMBEDDINGS_API_PROVIDER", "local").strip().lower()
    return provider, os.getenv("NOESIS_EMBEDDINGS_API_MODEL", "").strip() or (DEFAULT_MODEL if provider == "local" else "")


def _unavailable(code: str) -> HTTPException:
    return HTTPException(status_code=503, detail={"code": code})


def _embed(texts: list[str]) -> tuple[str, str, Any]:
    """One batch at a time: the model uses every thread it may have."""
    global _loaded
    settings = _settings()
    provider, model = settings
    if provider not in LOCAL:
        raise _unavailable("embeddings_provider_not_local")
    with _lock:
        try:
            if _loaded is None or _loaded[0] != settings:
                from services.embeddings.provider import EmbeddingProvider

                _loaded = (settings, EmbeddingProvider(provider=provider, model_name=model or None, max_retries=1))
            backend = _loaded[1]
            return LOCAL[provider], model or backend.backend.name(), backend.embed_texts(texts)
        except Exception as error:  # a missing package, no model files, not enough memory
            logger.warning("Embeddings are unavailable: %s", type(error).__name__)
            raise _unavailable("embeddings_unavailable") from error


@router.post("")
def create_embeddings(request: Request, body: EmbeddingRequest) -> dict[str, Any]:
    if PERMISSION not in (api_key_permissions(request) or []):
        raise HTTPException(status_code=403, detail={"code": "embeddings_denied", "required": PERMISSION})
    kind, model, vectors = _embed(body.texts)
    if len(vectors) != len(body.texts):
        raise _unavailable("embeddings_unavailable")
    return {"contract": CONTRACT, "model": model, "kind": kind, "dimensions": int(vectors.shape[1]),
            "vectors": [base64.b64encode(vector.astype("<f4").tobytes()).decode() for vector in vectors]}
