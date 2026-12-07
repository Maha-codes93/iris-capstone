"""Text embeddings.

Default (design document): OpenAI text-embedding-3-small, when OPENAI_API_KEY is set.
Fallback: a local, deterministic hashed bag-of-words embedding that needs no key,
so tests and the offline mode still work.

`LCEmbeddings` adapts either backend to LangChain's Embeddings interface, so the
LangChain Chroma retriever uses exactly the same vectors as the rest of IRIS.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import List

DIM = 1024
_STOP = set(
    """a an and are as at be been but by for from had has have he her his i if in into is it
    its of on or our she so that the their them then there these they this to was we were
    what when which who will with not no after before about over under one two three all
    any each other than also may can could would should""".split()
)
_TOKEN = re.compile(r"[a-z0-9][a-z0-9\-\.]*[a-z0-9]|[a-z0-9]")


def _stem(word: str) -> str:
    for suffix in ("ations", "ation", "ings", "ing", "edly", "ed", "ies", "es", "s"):
        if len(word) > len(suffix) + 3 and word.endswith(suffix):
            return word[: -len(suffix)] + ("y" if suffix == "ies" else "")
    return word


def tokenize(text: str) -> List[str]:
    return [_stem(t) for t in _TOKEN.findall(text.lower()) if t not in _STOP]


def _bucket(feature: str) -> tuple[int, float]:
    h = int(hashlib.md5(feature.encode()).hexdigest(), 16)
    return h % DIM, (1.0 if (h >> 64) & 1 else -1.0)


def local_embed(text: str) -> List[float]:
    tokens = tokenize(text)
    counts: dict[str, int] = {}
    for tok in tokens:
        counts[tok] = counts.get(tok, 0) + 1
    for a, b in zip(tokens, tokens[1:]):
        key = f"{a}_{b}"
        counts[key] = counts.get(key, 0) + 1
    vec = [0.0] * DIM
    for feat, c in counts.items():
        idx, sign = _bucket(feat)
        weight = 1.0 + math.log(c)
        vec[idx] += sign * weight * (0.6 if "_" in feat else 1.0)
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


class Embedder:
    BATCH = 256

    def __init__(self, backend: str = "openai", model: str = "text-embedding-3-small", usage=None):
        self.backend = backend
        self.model = model
        self.usage = usage          # LLMClient, to count embedding tokens
        self._client = None
        if backend == "openai":
            if not os.getenv("OPENAI_API_KEY"):
                self.backend = "local"
            else:
                from openai import OpenAI

                self._client = OpenAI(max_retries=2, timeout=60)

    @property
    def name(self) -> str:
        return f"openai:{self.model}" if self.backend == "openai" else "local-hashed-bow-1024"

    @property
    def slug(self) -> str:
        """Short name used to keep separate vector stores per embedding model (dimensions differ)."""
        return "openai_" + self.model.split("/")[-1].replace("-", "_") if self.backend == "openai" else "local"

    def embed(self, texts: List[str]) -> List[List[float]]:
        if self.backend == "openai" and self._client is not None:
            out: List[List[float]] = []
            for i in range(0, len(texts), self.BATCH):
                batch = [t if t.strip() else " " for t in texts[i:i + self.BATCH]]
                resp = self._client.embeddings.create(model=self.model, input=batch)
                if self.usage is not None:
                    self.usage.add_usage(prompt=getattr(resp.usage, "prompt_tokens", 0), calls=0)
                out.extend(d.embedding for d in sorted(resp.data, key=lambda d: d.index))
            return out
        return [local_embed(t) for t in texts]


try:
    from langchain_core.embeddings import Embeddings as _LCBase
except ImportError:  # LangChain is optional for the rules-only fallback
    _LCBase = object


class LCEmbeddings(_LCBase):
    """LangChain Embeddings adapter over an IRIS Embedder."""

    def __init__(self, embedder: Embedder):
        self.embedder = embedder

    def embed_documents(self, texts: List[str]) -> List[List[float]]:
        return self.embedder.embed(texts)

    def embed_query(self, text: str) -> List[float]:
        return self.embedder.embed([text])[0]


def cosine(a: List[float], b: List[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)
