"""Fingerprint -> vector.

* ``hashing`` (default): local, dependency-free, deterministic. Uses the
  fingerprint's weighted tokens with the signed hashing trick. No data leaves
  the box, which matters for identity logs.
* ``sentence-transformers``: local neural text embedding of ``Fingerprint.text``.
* ``openai``: ``text-embedding-3-large`` as in the original PLoB write-up.

Thresholds are embedder-specific: re-run ``entraprint tune`` after switching.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Protocol, Sequence

from . import vectors
from .fingerprint import Fingerprint
from .vectors import np


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, fps: Sequence[Fingerprint]): ...


def _normalise(m):
    norms = np.linalg.norm(m, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return (m / norms).astype(np.float32)


@lru_cache(maxsize=1 << 16)
def token_hash(token: str) -> int:
    """FNV-1a 32-bit over UTF-8, then the murmur3 fmix32 finaliser.

    Chosen because it is trivial to reproduce bit-for-bit in JavaScript
    (Math.imul), so a browser or KQL port can produce identical vectors.
    """
    h = 0x811C9DC5
    for b in token.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


class HashingEmbedder:
    name = "hashing"

    def __init__(self, dim: int = 2048):
        self.dim = dim

    def _slot(self, token: str) -> tuple[int, float]:
        h = token_hash(token)
        return h % self.dim, (1.0 if h >> 31 else -1.0)

    def embed(self, fps: Sequence[Fingerprint]):
        """L2-normalised float32 vectors: a NumPy matrix, or sparse rows without NumPy."""
        if not vectors.NUMPY:
            rows = []
            for fp in fps:
                r: dict[int, float] = {}
                for tok in sorted(fp.tokens):
                    j, sign = self._slot(tok)
                    r[j] = r.get(j, 0.0) + sign * fp.tokens[tok]
                rows.append(r)
            return vectors.normalise_rows(rows, self.dim)
        m = np.zeros((len(fps), self.dim), dtype=np.float64)
        for i, fp in enumerate(fps):
            for tok in sorted(fp.tokens):  # fixed order => bit-identical sums across languages
                w = fp.tokens[tok]
                j, sign = self._slot(tok)
                m[i, j] += sign * w
        return _normalise(m)


    def kv_ratio(self, fp: Fingerprint) -> float | None:
        """||v|| / ||v without its Key Vault tokens|| of a fingerprint's raw (unnormalised) vector, or
        None when it has no Key Vault token. A session without Key Vault events is scored against a
        baseline row as if the row had none either: its cosine with the stored (normalised) row,
        times this ratio (the Key Vault tokens occupy slots the session does not use, so they only
        add to the row's norm). Stored per baseline row (engine._embed_into, meta "kvr")."""
        from .keyvault import is_kv_token
        if not any(is_kv_token(t) for t in fp.tokens):
            return None
        return self._ratio(fp, is_kv_token)

    def ratios(self, fp: Fingerprint) -> dict:
        """The per-row ratios stored as baseline row meta (engine._embed_into): "kvr" (without Key Vault
        tokens, kv_ratio), and for a row with Azure Storage tokens "str" (without them) and "axr" (without
        either). A query is scored against each row as if the row had none of the token families the query
        lacks (store.kv_scale)."""
        from .keyvault import is_kv_token
        from .storage import is_st_token
        out = {}
        kv = any(is_kv_token(t) for t in fp.tokens)
        st = any(is_st_token(t) for t in fp.tokens)
        if kv:
            r = self._ratio(fp, is_kv_token)
            if r is not None:
                out["kvr"] = r
        if st:
            r = self._ratio(fp, is_st_token)
            if r is not None:
                out["str"] = r
            r = self._ratio(fp, lambda t: is_kv_token(t) or is_st_token(t))
            if r is not None:
                out["axr"] = r
        return out

    def _ratio(self, fp: Fingerprint, drop) -> float | None:
        full: dict[int, float] = {}
        rest: dict[int, float] = {}
        for tok in sorted(fp.tokens):
            j, sign = self._slot(tok)
            full[j] = full.get(j, 0.0) + sign * fp.tokens[tok]
            if not drop(tok):
                rest[j] = rest.get(j, 0.0) + sign * fp.tokens[tok]
        nf = sum(v * v for v in full.values()) ** 0.5
        nr = sum(v * v for v in rest.values()) ** 0.5
        return round(nf / nr, 6) if nr > 0 and nf > 0 else None


class SentenceTransformerEmbedder:
    name = "sentence-transformers"

    def __init__(self, model: str = "all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # optional dependency
        self.model = SentenceTransformer(model)
        self.dim = self.model.get_sentence_embedding_dimension()

    def embed(self, fps: Sequence[Fingerprint]):
        return _normalise(np.asarray(self.model.encode([fp.text for fp in fps])))


class OpenAIEmbedder:
    name = "openai"

    def __init__(self, model: str = "text-embedding-3-large"):
        from openai import OpenAI  # optional dependency
        self.client = OpenAI()
        self.model = model
        self.dim = 3072 if model.endswith("large") else 1536

    def embed(self, fps: Sequence[Fingerprint]):
        out = []
        for i in range(0, len(fps), 256):
            resp = self.client.embeddings.create(model=self.model, input=[f.text for f in fps[i:i + 256]])
            out.extend(d.embedding for d in resp.data)
        return _normalise(np.asarray(out))


def get_embedder(name: str, **kw) -> Embedder:
    if name == "hashing":
        return HashingEmbedder(**kw)
    if name in ("sentence-transformers", "st"):
        return SentenceTransformerEmbedder(**kw)
    if name == "openai":
        return OpenAIEmbedder(**kw)
    raise ValueError(f"unknown embedder {name!r}")
