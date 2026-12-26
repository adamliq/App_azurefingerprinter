"""Vector maths for the embedder, the store and the engine, with or without NumPy.

NumPy is used when it is installed (the CLI). Splunk's bundled Python has no NumPy, so
without it the same operations run in pure Python on sparse rows. Hashing vectors have a
few dozen non-zeros out of 2048 dimensions, so an inverted index gives *exact* cosine
search quickly. Values are kept at float32 precision, and the pure-Python store reads and
writes the same ``vectors.npy`` as the NumPy store. A baseline built by the CLI can
therefore be used in Splunk, and the other way round.

``NUMPY`` is read at call time; set ``ENTRAPRINT_PURE=1`` (or the attribute, in tests) to
force the pure-Python path.
"""
from __future__ import annotations

import ast
import json
import math
import os
import struct
import sys
from array import array
from pathlib import Path

try:  # pragma: no cover - which branch runs depends on the interpreter
    import numpy as np
except ImportError:  # Splunk's Python
    np = None

NUMPY = np is not None and os.environ.get("ENTRAPRINT_PURE") != "1"

_F32 = struct.Struct("<f")


def f32(x: float) -> float:
    """Round to the nearest float32, as NumPy's float32 arrays hold it."""
    try:
        return _F32.unpack(_F32.pack(x))[0]
    except OverflowError:
        return x


class SparseRows(list):
    """A list of L2-normalised sparse rows (dict: column -> float32 value)."""

    dim = 0


def normalise_rows(rows: list[dict[int, float]], dim: int) -> SparseRows:
    """Like embed._normalise: divide in float64 by the L2 norm, then round to float32."""
    out = SparseRows()
    out.dim = dim
    for r in rows:
        n = math.sqrt(math.fsum(v * v for v in r.values())) or 1.0
        out.append({j: f32(v / n) for j, v in sorted(r.items()) if v != 0.0})
    return out


def dot(a: dict[int, float], b: dict[int, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return f32(math.fsum(v * b[j] for j, v in a.items() if j in b))


def take(V, i: int):
    """Row i as a one-row matrix."""
    if not isinstance(V, SparseRows):
        return V[i:i + 1]
    out = SparseRows([V[i]])
    out.dim = V.dim
    return out


def pairs_at_least(V, threshold: float, tick=None) -> list[tuple[int, int]]:
    """(i, j), i < j, of rows with cosine >= threshold, in row-major order. tick(i) after each
    row of the sparse path."""
    if not isinstance(V, SparseRows):
        S = V @ V.T
        ii, jj = np.where(np.triu(S, 1) >= threshold)
        return list(zip(ii.tolist(), jj.tolist()))
    index: dict[int, list[tuple[int, float]]] = {}
    for i, r in enumerate(V):
        for j, v in r.items():
            index.setdefault(j, []).append((i, v))
    out = []
    for i, r in enumerate(V):
        acc: dict[int, list[float]] = {}
        for j, v in r.items():
            for o, w in index[j]:
                if o > i:
                    acc.setdefault(o, []).append(v * w)
        out.extend((i, o) for o, parts in sorted(acc.items()) if f32(math.fsum(parts)) >= threshold)
        if threshold <= 0.0:  # rows sharing no column have cosine 0
            out.extend((i, o) for o in range(i + 1, len(V)) if o not in acc)
        if tick:
            tick(i + 1)
    return sorted(out)


def row_items(V, i: int) -> list[list]:
    """Row i as sorted [[column, value], ...] of its non-zeros (for JSON)."""
    if isinstance(V, SparseRows):
        return [[j, v] for j, v in sorted(V[i].items())]
    r = V[i]
    return [[int(j), float(r[j])] for j in np.nonzero(r)[0]]


def sim(V, a: int, b: int) -> float:
    if isinstance(V, SparseRows):
        return dot(V[a], V[b])
    return float(V[a] @ V[b])


def percentile(values, p: float) -> float:
    """NumPy's default (linear) percentile."""
    if NUMPY:
        return float(np.percentile(values, p))
    xs = sorted(values)
    if not xs:
        raise ValueError("percentile of an empty list")
    pos = (len(xs) - 1) * p / 100.0
    lo = math.floor(pos)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (pos - lo)


# ---------------------------------------------------------------------- .npy without NumPy
def _write_npy(path: Path, rows: SparseRows, dim: int) -> None:
    header = f"{{'descr': '<f4', 'fortran_order': False, 'shape': ({len(rows)}, {dim}), }}"
    pad = 64 - (10 + len(header) + 1) % 64
    header = header + " " * pad + "\n"
    with open(path, "wb") as fh:
        fh.write(b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header.encode("latin1"))
        for r in rows:
            dense = array("f", bytes(4 * dim))
            for j, v in r.items():
                dense[j] = v
            if sys.byteorder != "little":
                dense.byteswap()
            fh.write(dense.tobytes())


def _read_npy(path: Path) -> SparseRows:
    data = path.read_bytes()
    if data[:6] != b"\x93NUMPY":
        raise ValueError(f"{path} is not a .npy file")
    major = data[6]
    hlen, start = (struct.unpack("<H", data[8:10])[0], 10) if major == 1 else (struct.unpack("<I", data[8:12])[0], 12)
    header = ast.literal_eval(data[start:start + hlen].decode("latin1"))
    if header["descr"] not in ("<f4", "<f8") or header["fortran_order"]:
        raise ValueError(f"{path}: unsupported layout {header}")
    n, dim = header["shape"]
    values = array("f" if header["descr"] == "<f4" else "d")
    values.frombytes(data[start + hlen:])
    if sys.byteorder != "little":
        values.byteswap()
    rows = SparseRows()
    rows.dim = dim
    for i in range(n):
        row = values[i * dim:(i + 1) * dim]
        rows.append({j: f32(v) for j, v in enumerate(row) if v != 0.0})
    return rows


def _scaled(s: float, scale, i: int) -> float:
    """A row's score times its Key Vault ratio (NumpyStore: float32 product, capped at 1)."""
    if scale is None or scale[i] == 1.0:
        return s
    return min(f32(f32(s) * f32(scale[i])), 1.0)


class SparseStore:
    """NumpyStore's interface on sparse rows: exact cosine search through an inverted index."""

    def __init__(self, dim: int):
        self.dim = dim
        self.rows = SparseRows()
        self.rows.dim = dim
        self.meta: list[dict] = []
        self._index: dict[int, list[tuple[int, float]]] | None = None
        self._by_entity: dict[str, list[int]] | None = None

    def __len__(self) -> int:
        return len(self.meta)

    def add(self, rows: SparseRows, meta: list[dict]) -> None:
        assert len(rows) == len(meta)
        self.rows.extend(rows)
        self.meta.extend(meta)
        self._index = self._by_entity = None

    def _ensure(self) -> None:
        if self._index is None:
            self._index, self._by_entity = {}, {}
            for i, r in enumerate(self.rows):
                for j, v in r.items():
                    self._index.setdefault(j, []).append((i, v))
                self._by_entity.setdefault(self.meta[i]["entity"], []).append(i)

    def search(self, q: SparseRows, k: int = 5, exclude_entity: str | None = None,
               only_entity: str | None = None, kv_free=None) -> list[list[tuple[float, dict]]]:
        """Top-k cosine matches per query row; ties go to the older row, as in NumpyStore. ``kv_free``:
        per query row, True to score it against the rows as if they had no Key Vault tokens."""
        if len(self) == 0:
            return [[] for _ in range(len(q))]
        self._ensure()
        excluded = set(self._by_entity.get(exclude_entity, [])) if exclude_entity else set()
        scales: dict = {}
        sto: set = set()
        if kv_free is not None and any(kv_free):
            from .store import ST_FREE_MODES, kv_scale, storage_only_rows
            for mode in dict.fromkeys(x for x in kv_free if x):
                scales[mode] = kv_scale(self.meta, mode)
            if any(x in ST_FREE_MODES for x in kv_free):
                sto = set(storage_only_rows(self.meta))
        base_excluded = excluded
        out = []
        for n, qr in enumerate(q):
            sc = scales.get(kv_free[n]) if scales and kv_free[n] else None
            excluded = base_excluded | sto if sto and kv_free[n] in ("str", "ax") else base_excluded
            if only_entity:
                cand = self._by_entity.get(only_entity, [])
                scored = [(_scaled(dot(qr, self.rows[i]), sc, i), i) for i in cand if i not in excluded]
            else:
                acc: dict[int, list[float]] = {}
                for j, v in qr.items():
                    for i, w in self._index.get(j, ()):
                        acc.setdefault(i, []).append(v * w)
                scored = [(_scaled(f32(math.fsum(p)), sc, i), i) for i, p in acc.items() if i not in excluded]
                # rows sharing no column score 0, which can outrank negative overlaps
                zeros, i = [], 0
                while len(zeros) < k and i < len(self.rows):
                    if i not in acc and i not in excluded:
                        zeros.append((0.0, i))
                    i += 1
                scored += zeros
            scored.sort(key=lambda t: (-t[0], t[1]))
            out.append([(s, self.meta[i]) for s, i in scored[:k]])
        return out

    def loo_cross(self, tick=None) -> tuple[list[float], list[float]]:
        """Each row's best match among the other rows, and among other identities' rows.
        tick(i) after each row."""
        self._ensure()
        n = len(self.rows)
        ents = [m["entity"] for m in self.meta]
        loo, cross = [], []
        for i, r in enumerate(self.rows):
            acc: dict[int, list[float]] = {}
            for j, v in r.items():
                for o, w in self._index[j]:
                    if o != i:
                        acc.setdefault(o, []).append(v * w)
            s = {o: f32(math.fsum(p)) for o, p in acc.items()}
            others = n - 1 - len(s)  # rows sharing no column: cosine 0
            best = max(s.values(), default=-math.inf)
            loo.append(max(best, 0.0) if others > 0 else best)
            xs = [v for o, v in s.items() if ents[o] != ents[i]]
            other_ents = len(self.rows) - len(self._by_entity[ents[i]])
            zero_cross = other_ents - len(xs) > 0
            c = max(xs, default=-math.inf)
            c = max(c, 0.0) if zero_cross else c
            if math.isfinite(c):
                cross.append(c)
            if tick:
                tick(i + 1)
        return loo, cross

    def save(self, directory: Path) -> None:
        _write_npy(directory / "vectors.npy", self.rows, self.dim)
        (directory / "vectors_meta.json").write_text(json.dumps(self.meta))

    @classmethod
    def load(cls, directory: Path) -> "SparseStore":
        rows = _read_npy(directory / "vectors.npy")
        st = cls(rows.dim)
        st.rows = rows
        st.meta = json.loads((directory / "vectors_meta.json").read_text())
        return st


def make_store(dim: int):
    if NUMPY:
        from .store import NumpyStore
        return NumpyStore(dim)
    return SparseStore(dim)


def load_store(directory: Path):
    if NUMPY:
        from .store import NumpyStore
        return NumpyStore.load(directory)
    return SparseStore.load(directory)
