"""Long-term memory: ChromaDB collections for incident cases, playbooks, ATT&CK
techniques, service-desk tickets (one ticket per chunk), analyst notes and the
Tree-of-Thoughts nodes (so every agent sees the same reasoning tree).

ChromaDB is the design document's choice. `langchain_store()` exposes the same
collection as a LangChain `Chroma` vector store, which the Forecaster uses as its
retriever. A small in-memory store with the same interface is the fallback for
tests.

Every stored chunk has a stable chunk ID (for example "IR-2025-007#root_cause")
so the Reviewer can check citations.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Dict, List, Optional

from .embeddings import Embedder, cosine
from .models import Chunk

COLLECTIONS = ("incidents", "playbooks", "techniques", "tickets", "analyst_notes", "tot_nodes")
CHROMA_BATCH = 2000


def date_num(iso: str) -> int:
    """2025-02-18 -> 20250218, so date filters work as number comparisons."""
    try:
        return int(date.fromisoformat(iso[:10]).strftime("%Y%m%d"))
    except ValueError:
        return 0


def _matches(meta: Dict, where: Optional[Dict]) -> bool:
    if not where:
        return True
    for key, cond in where.items():
        val = meta.get(key)
        if isinstance(cond, dict):
            for op, ref in cond.items():
                if op == "$gte" and not (val is not None and val >= ref):
                    return False
                if op == "$lte" and not (val is not None and val <= ref):
                    return False
                if op == "$ne" and val == ref:
                    return False
                if op == "$in" and val not in ref:
                    return False
        elif val != cond:
            return False
    return True


def _to_chroma_where(where: Optional[Dict]) -> Optional[Dict]:
    if not where:
        return None
    parts = [{k: v} for k, v in where.items()]
    return parts[0] if len(parts) == 1 else {"$and": parts}


class InMemoryStore:
    backend = "in-memory"

    def __init__(self, embedder: Embedder):
        self.embedder = embedder
        self._data: Dict[str, Dict[str, tuple]] = {c: {} for c in COLLECTIONS}

    def add(self, collection: str, chunks: List[Chunk]) -> None:
        vecs = self.embedder.embed([c.text for c in chunks])
        for c, v in zip(chunks, vecs):
            self._data[collection][c.chunk_id] = (c.text, dict(c.metadata), v)

    def query(self, collection: str, text: str, k: int = 5, where: Optional[Dict] = None) -> List[Chunk]:
        q = self.embedder.embed([text])[0]
        scored = [
            Chunk(cid, t, m, cosine(q, v))
            for cid, (t, m, v) in self._data[collection].items()
            if _matches(m, where)
        ]
        return sorted(scored, key=lambda c: c.score, reverse=True)[:k]

    def query_langchain(self, collection: str, text: str, k: int = 5, where: Optional[Dict] = None) -> List[Chunk]:
        return self.query(collection, text, k, where)

    def get(self, chunk_id: str) -> Optional[Chunk]:
        for coll in self._data.values():
            if chunk_id in coll:
                t, m, _ = coll[chunk_id]
                return Chunk(chunk_id, t, m, 1.0)
        return None

    def all(self, collection: str, where: Optional[Dict] = None) -> List[Chunk]:
        return [Chunk(cid, t, m) for cid, (t, m, _) in self._data[collection].items() if _matches(m, where)]

    def count(self, collection: str) -> int:
        return len(self._data[collection])

    def delete(self, collection: str, ids: List[str]) -> None:
        for i in ids:
            self._data[collection].pop(i, None)

    def reset(self) -> None:
        self._data = {c: {} for c in COLLECTIONS}


class ChromaStore:
    backend = "chromadb"

    def __init__(self, embedder: Embedder, path: Optional[Path] = None):
        import chromadb

        self.embedder = embedder
        self._chromadb = chromadb
        self._path = path
        self._client = chromadb.PersistentClient(path=str(path)) if path else chromadb.EphemeralClient()
        self._open()

    def _open(self) -> None:
        self._cols = {
            name: self._client.get_or_create_collection(
                name=name, embedding_function=None, metadata={"hnsw:space": "cosine"}
            )
            for name in COLLECTIONS
        }

    def add(self, collection: str, chunks: List[Chunk]) -> None:
        for i in range(0, len(chunks), CHROMA_BATCH):
            part = chunks[i:i + CHROMA_BATCH]
            self._cols[collection].upsert(
                ids=[c.chunk_id for c in part],
                documents=[c.text for c in part],
                metadatas=[c.metadata or {"_": 0} for c in part],
                embeddings=self.embedder.embed([c.text for c in part]),
            )

    def langchain_store(self, collection: str):
        """The same ChromaDB collection as a LangChain vector store (used as the Forecaster's retriever)."""
        from langchain_chroma import Chroma

        from .embeddings import LCEmbeddings

        return Chroma(client=self._client, collection_name=collection, embedding_function=LCEmbeddings(self.embedder))

    def query_langchain(self, collection: str, text: str, k: int = 5, where: Optional[Dict] = None) -> List[Chunk]:
        """Similarity search through LangChain's Chroma retriever; scores are cosine similarity."""
        if self._cols[collection].count() == 0:
            return []
        lc = self.langchain_store(collection)
        hits = lc.similarity_search_with_score(text, k=min(k, self._cols[collection].count()),
                                               filter=_to_chroma_where(where))
        return [Chunk(doc.id, doc.page_content, dict(doc.metadata or {}), 1.0 - float(dist)) for doc, dist in hits]

    def query(self, collection: str, text: str, k: int = 5, where: Optional[Dict] = None) -> List[Chunk]:
        col = self._cols[collection]
        n = col.count()
        if n == 0:
            return []
        res = col.query(
            query_embeddings=self.embedder.embed([text]),
            n_results=min(k, n),
            where=_to_chroma_where(where),
        )
        out = []
        for cid, doc, meta, dist in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0]):
            out.append(Chunk(cid, doc, meta or {}, 1.0 - float(dist)))
        return out

    def get(self, chunk_id: str) -> Optional[Chunk]:
        for col in self._cols.values():
            res = col.get(ids=[chunk_id])
            if res["ids"]:
                return Chunk(chunk_id, res["documents"][0], res["metadatas"][0] or {}, 1.0)
        return None

    def all(self, collection: str, where: Optional[Dict] = None) -> List[Chunk]:
        res = self._cols[collection].get(where=_to_chroma_where(where))
        return [Chunk(i, d, m or {}) for i, d, m in zip(res["ids"], res["documents"], res["metadatas"])]

    def count(self, collection: str) -> int:
        return self._cols[collection].count()

    def delete(self, collection: str, ids: List[str]) -> None:
        if ids:
            self._cols[collection].delete(ids=ids)

    def reset(self) -> None:
        for name in COLLECTIONS:
            try:
                self._client.delete_collection(name)
            except Exception:  # noqa: BLE001 - collection may not exist
                pass
        self._open()


def make_store(backend: str = "chroma", embedder: Optional[Embedder] = None, path: Optional[Path] = None):
    embedder = embedder or Embedder()
    if backend == "chroma":
        try:
            return ChromaStore(embedder, path)
        except ImportError:
            pass
    return InMemoryStore(embedder)
