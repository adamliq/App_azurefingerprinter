"""Vector store with cosine nearest-neighbour search.

The default is an exact in-memory NumPy store persisted to disk; it handles
hundreds of thousands of sessions comfortably. ``MilvusStore`` offers the same
interface for estates that need Milvus (as in the PLoB write-up).
"""
from __future__ import annotations

import json
from pathlib import Path

from .vectors import np  # None in Splunk's Python: vectors.SparseStore is used there


class NumpyStore:
    def __init__(self, dim: int):
        self.dim = dim
        self.vectors = np.zeros((0, dim), dtype=np.float32)
        self.meta: list[dict] = []

    def __len__(self) -> int:
        return len(self.meta)

    def add(self, vectors, meta: list[dict]) -> None:
        assert vectors.shape[1] == self.dim and len(vectors) == len(meta)
        self.vectors = np.vstack([self.vectors, vectors.astype(np.float32)])
        self.meta.extend(meta)

    def search(self, q, k: int = 5, exclude_entity: str | None = None,
               only_entity: str | None = None, kv_free=None) -> list[list[tuple[float, dict]]]:
        """Cosine similarity (vectors are L2-normalised so it is a dot product). ``kv_free``: per query
        row, True to score it against the rows as if they had no Key Vault tokens (kv_scale)."""
        if len(self) == 0:
            return [[] for _ in range(len(q))]
        sims = q @ self.vectors.T
        if kv_free is not None and any(kv_free):
            sc = kv_scale(self.meta)
            if sc is not None:
                m = np.asarray(kv_free, dtype=bool)
                sims[m] = np.minimum(sims[m] * np.asarray(sc, dtype=np.float32), np.float32(1.0))
        if exclude_entity or only_entity:
            ents = np.array([m["entity"] for m in self.meta])
            if exclude_entity:
                sims[:, ents == exclude_entity] = -np.inf
            if only_entity:
                sims[:, ents != only_entity] = -np.inf
        out = []
        for row in sims:
            idx = np.argsort(-row, kind="stable")[:k]  # ties: oldest row first
            out.append([(float(row[i]), self.meta[i]) for i in idx if np.isfinite(row[i])])
        return out

    def save(self, directory: Path) -> None:
        np.save(directory / "vectors.npy", self.vectors)
        (directory / "vectors_meta.json").write_text(json.dumps(self.meta))

    @classmethod
    def load(cls, directory: Path) -> "NumpyStore":
        v = np.load(directory / "vectors.npy")
        st = cls(v.shape[1])
        st.vectors = v
        st.meta = json.loads((directory / "vectors_meta.json").read_text())
        return st


def kv_scale(meta: list[dict]):
    """Each row's Key Vault ratio (meta "kvr", engine._embed_into; 1.0 without), None when no row has one."""
    if not any("kvr" in m for m in meta):
        return None
    return [float(m.get("kvr", 1.0)) for m in meta]


class MilvusStore:  # pragma: no cover - needs a Milvus server
    """Same interface as NumpyStore, backed by Milvus (pip install pymilvus)."""

    def __init__(self, dim: int, uri: str = "http://localhost:19530", collection: str = "entraprint"):
        from pymilvus import MilvusClient
        self.dim, self.collection = dim, collection
        self.client = MilvusClient(uri=uri)
        if not self.client.has_collection(collection):
            self.client.create_collection(collection, dimension=dim, metric_type="COSINE",
                                          auto_id=True, enable_dynamic_field=True)

    def __len__(self) -> int:
        return int(self.client.get_collection_stats(self.collection)["row_count"])

    def add(self, vectors, meta: list[dict]) -> None:
        rows = [{"vector": v.tolist(), **m} for v, m in zip(vectors, meta)]
        self.client.insert(self.collection, rows)

    def search(self, q, k=5, exclude_entity=None, only_entity=None, kv_free=None):   # kv_free: not supported
        flt = ""
        if exclude_entity:
            flt = f'entity != "{exclude_entity}"'
        if only_entity:
            flt = f'entity == "{only_entity}"'
        res = self.client.search(self.collection, data=[v.tolist() for v in q], limit=k,
                                 filter=flt, output_fields=["entity", "session_id", "start"])
        return [[(float(h["distance"]), {k: h["entity"].get(k) for k in ("entity", "session_id", "start")})
                 for h in hits] for hits in res]
