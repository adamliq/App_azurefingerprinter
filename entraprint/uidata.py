"""The data behind the entraprint page, as JSON-ready dicts.

The Splunk commands (``entraprintdetect output=ui``, ``| entraprintstate``) return these as
rows, and ``entraprint demo-site`` writes them into the static demo of the page. No splunklib.
"""
from __future__ import annotations

import json
import math
import time
from pathlib import Path

from . import __version__
from .analyst import atype_of, build_prompt
from .cisa_report import table_info
from .engine import Records, State, tune_from_scores, tune_scores
from .progress import silent
from .vectors import row_items


def _matrix(st: State):
    return st.store.rows if hasattr(st.store, "rows") else st.store.vectors


# anomaly fields (beyond the fixed ones below) that ui_rows copies onto the session's row
ANOMALY_UI_KEYS: list[str] = [
    "cisa",
]
ANOMALY_UI_KEYS.append("patterns")      # patternrun.py: the session's known-pattern matches
ANOMALY_UI_KEYS.append("campaign")      # campaigns.py: the id of the session's campaign
ANOMALY_UI_KEYS.append("class")         # classify.py: intent x outcome
ANOMALY_UI_KEYS.append("archetype")     # archetypes.py: the session's archetype (id, label, emerging)


def ui_rows(report: dict, records: Records, skipped: int, baseline: str, extra: dict | None = None):
    """entraprintdetect output=ui: a "_run" row, then one row per session (JSON). ``extra`` adds
    to the run row (the collected dataset's source, how many clean sessions were learned)."""
    by_id = {a["session_id"]: a for a in report["anomalies"]}
    yield {"session_id": "_run", "json": json.dumps({
        "baseline": baseline, "records": records.records, "skipped": skipped, "sessions": report["sessions"],
        "anomalies": len(by_id), "thresholds": report.get("thresholds"),
        "score_distribution": report.get("score_distribution"), "at": time.time(), "engine": __version__,
        **(extra or {})})}
    # report-level blocks of the enrich steps (enrich.py): the page's run.x[name]
    for name, data in (report.get("blocks") or {}).items():
        yield from block_rows(name, data)
    for r in report.get("results", []):
        a = by_id.get(r["session_id"])
        if a:
            atype = atype_of(a["types"])
            r = {**r, "cluster": a.get("cluster"), "analysis": a["analysis"], "related": a.get("related"),
                 "privileged": a.get("privileged"), "features": a.get("features"),
                 "prompt": build_prompt(a, atype), **{k: a[k] for k in ANOMALY_UI_KEYS if k in a}}
        yield {"_time": r["start"], "session_id": r["session_id"], "json": json.dumps(r, separators=(",", ":"))}


# a block's JSON longer than this goes to the page in several rows (a Splunk field, and the CSV
# of the chunked protocol, should stay well under 128 KB)
BLOCK_PART = 60_000


def block_rows(name: str, data):
    """The rows of one report block: {"block": data}, or, when its JSON is longer than
    BLOCK_PART, consecutive rows {"part": i, "parts": n, "text": <slice of the JSON>} that the
    page joins in part order (engine.js buildRun)."""
    sid = f"_x:{name}"
    text = json.dumps(data, separators=(",", ":"))
    if len(text) <= BLOCK_PART:
        yield {"session_id": sid, "json": json.dumps({"session_id": sid, "block": data}, separators=(",", ":"))}
        return
    parts = [text[i:i + BLOCK_PART] for i in range(0, len(text), BLOCK_PART)]
    for i, t in enumerate(parts):
        yield {"session_id": sid, "json": json.dumps({"session_id": sid, "part": i, "parts": len(parts), "text": t},
                                                     separators=(",", ":"))}


def _hist(values: list[float], bins: int = 40, lo: float | None = None, hi: float = 1.0) -> dict:
    """Pre-binned histogram, as the page's charts take it."""
    if not values:
        return {"lo": 0.0, "hi": 1.0, "counts": []}
    lo = math.floor(min(values) * 100) / 100 if lo is None else lo  # a round axis start
    lo = min(lo, hi - 0.01)
    w = (hi - lo) / bins
    counts = [0] * bins
    for v in values:
        counts[min(bins - 1, max(0, int((v - lo) / w)))] += 1
    return {"lo": round(lo, 6), "hi": hi, "counts": counts}


def state_info(name: str, d: Path, st: State) -> dict:
    """Statistics of a saved baseline: what entraprintstate action=info returns."""
    meta = st.store.meta
    V = _matrix(st)
    vecs = [row_items(V, i) for i in range(len(meta))]
    nnz = [len(v) for v in vecs]
    posting: dict[int, int] = {}
    for v in vecs:
        for j, _ in v:
            posting[j] = posting.get(j, 0) + 1
    nnz_hist: dict[int, int] = {}
    for n in nnz:
        nnz_hist[n] = nnz_hist.get(n, 0) + 1
    files = {f.name: f.stat().st_size for f in sorted(d.iterdir()) if f.is_file()}
    starts = [m["start"] for m in meta]
    dim = st.store.dim
    return {
        "baseline": name, "path": str(d), "built": (d / "config.json").stat().st_mtime,
        "sessions": len(meta), "identities": len({m["entity"] for m in meta}),
        "kinds": {k: sum(1 for m in meta if m.get("kind") == k) for k in sorted({m.get("kind") for m in meta})},
        "from": min(starts) if starts else None, "to": max(starts) if starts else None,
        "profiles": len(st.profiles.identities),
        "embedder": st.embedder_name, "fingerprints": st.fingerprints, "cfg": st.cfg.to_dict(),
        "cisa": table_info(st.cfg),
        "store": {
            "dim": dim, "rows": len(meta), "dims_used": len(posting),
            "avg_nnz": sum(nnz) / len(nnz) if nnz else 0, "min_nnz": min(nnz, default=0),
            "max_nnz": max(nnz, default=0), "density": (sum(nnz) / (len(nnz) * dim)) if nnz else 0,
            "nnz_histogram": sorted(nnz_hist.items()), "longest_posting": max(posting.values(), default=0),
            "posting_hist": _hist([math.log10(v) for v in posting.values()], 20, 0.0,
                                  max(1.0, math.log10(max(posting.values(), default=1)) + 0.01)),
            "vector_bytes": files.get("vectors.npy"), "dense_equivalent_bytes": len(meta) * dim * 4,
        },
        "files": files,
    }


def state_sessions(st: State, text: bool = False):
    """One dict per baseline session, with its sparse vector (entraprintstate action=sessions)."""
    V = _matrix(st)
    for i, m in enumerate(st.store.meta):
        row = {k: m.get(k) for k in ("session_id", "entity", "display", "kind", "start", "signals")}
        row["vector"] = row_items(V, i)
        if text:
            row["text"] = m.get("text")
        yield row


def state_tune(st: State, outlier_pct: float = 0.5, margin: float = 0.02, prog=None) -> dict:
    """Threshold tuning with its histograms (entraprintstate action=tune). The leave-one-out
    scores are computed once, for the suggestion and the histograms."""
    if len(st.store) < 10:
        raise ValueError("need at least 10 baseline sessions to tune")
    prog = silent(prog)
    prog.step("tune", "Each baseline session against the rest (leave-one-out)", len(st.store))
    loo, cross = tune_scores(st, prog)
    t = tune_from_scores(st, loo, cross, outlier_pct, margin)
    t.update({"loo_hist": _hist(loo), "cross_hist": _hist(cross), "params": {"outlierPct": outlier_pct,
              "margin": margin}, "at": time.time(), "current": {"outlier": st.cfg.outlier_threshold,
              "cluster": st.cfg.cluster_threshold},
              "cross_identity_nn": {str(k): v for k, v in t["cross_identity_nn"].items()},
              "loo_nn": {str(k): v for k, v in t["loo_nn"].items()}})
    return t
