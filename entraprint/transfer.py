"""Export and import of runs and configuration: the files the page and the CLI exchange.

A **Report JSON** is one detection run as the page holds it, in a versioned envelope:

    {"format": "entraprint-run", "version": 1, "engine": "<entraprint version>",
     "exported_at": "<ISO 8601 UTC>", "exported_by": "page" | "cli", "label": "<optional>",
     "run": {"meta":    {...the "_run" row of entraprintdetect output=ui...},
             "blocks":  {<name>: <report["blocks"][name]>, ...},
             "results": [{...one session, as the session rows of output=ui...}, ...]}}

``run`` holds exactly what the Splunk commands return to the page (``uidata.ui_rows``), parsed,
so the page opens a file through the same ``buildRun`` as a live run. The page writes it from
Data > Export (``splunk/ui/src/app/transfer.js``); ``entraprint detect --ui-report FILE`` writes
it from the CLI. The page reopens either one read-only.

A **config JSON** (``entraprint-config``, version 1) holds a baseline's effective configuration
(``cfg``: ``Config.to_dict()`` with its thresholds) and the page's preferences (``page``). The
page imports only the keys it can change safely (see ``transfer.js`` ``configDiff``).

A **baseline JSON** (``entraprint-baseline``, version 1) holds ``entraprintstate action=info``
and the session list of ``action=sessions``. It is for reading and audit; it is not imported.

Pure Python; it imports only the package version. The validator is the Python twin of the page's
``parseReport`` and applies the same rules.
"""
from __future__ import annotations

import json
import math
import time
from pathlib import Path

from . import __version__

RUN_FORMAT = "entraprint-run"
CONFIG_FORMAT = "entraprint-config"
BASELINE_FORMAT = "entraprint-baseline"
VERSION = 1
MAX_BYTES = 64 * 1024 * 1024  # the page refuses larger files before reading them


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def envelope(fmt: str, by: str = "cli", at: float | None = None, **body) -> dict:
    return {"format": fmt, "version": VERSION, "engine": __version__,
            "exported_at": _iso(time.time() if at is None else at), "exported_by": by, **body}


def report_from_rows(rows, label: str | None = None, by: str = "cli", at: float | None = None) -> dict:
    """The rows of ``uidata.ui_rows`` (or ``entraprintdetect output=ui``) as a Report JSON."""
    meta, blocks, results = None, {}, []
    parts: dict[str, dict] = {}   # a long block comes in several rows (uidata.block_rows): joined here
    for r in rows:
        sid = r.get("session_id")
        doc = json.loads(r["json"])
        if sid == "_run":
            meta = doc
        elif isinstance(sid, str) and sid.startswith("_x:"):
            if "parts" in doc and "block" not in doc:
                parts.setdefault(sid[3:], {})[doc["part"]] = doc["text"]
            else:
                blocks[sid[3:]] = doc.get("block")
        else:
            results.append(doc)
    if meta is None:
        raise ValueError("no _run row: not the output of entraprintdetect output=ui")
    for name, p in parts.items():
        blocks[name] = json.loads("".join(p[i] for i in sorted(p)))
    out = envelope(RUN_FORMAT, by, at, run={"meta": meta, "blocks": blocks, "results": results})
    if label:
        out["label"] = label
    return out


# What a Report JSON over MAX_BYTES gives up, in order, until it fits: (description, which sessions,
# keys). The page opens a session without them (transfer.js fills the defaults): it loses the
# vector search ("similar sessions") and the neighbour list for those sessions, nothing else.
SLIM_STEPS = (
    ("vectors and neighbours of non-anomalous sessions", False, ("vector", "neighbours")),
    ("fingerprint text of non-anomalous sessions", False, ("fingerprint",)),
    ("vectors and neighbours of anomalies", True, ("vector", "neighbours")),
)


def dumps_report(doc: dict, limit: int | None = None) -> tuple[str, list[str]]:
    """The Report JSON text, at most ``limit`` (default MAX_BYTES) bytes so the page and
    ``load_report`` accept it: when it is larger, drop SLIM_STEPS in order (``run.meta.slimmed``
    lists what went) and return (text, those steps). ReportError if it is still too large."""
    limit = MAX_BYTES if limit is None else limit
    dump = lambda d: json.dumps(d, separators=(",", ":"), default=str)  # noqa: E731
    text = dump(doc)
    done: list[str] = []
    for what, anomalous, keys in SLIM_STEPS:
        if len(text.encode("utf-8")) <= limit:
            return text, done
        for r in doc["run"]["results"]:
            if bool(r.get("types")) == anomalous:
                for k in keys:
                    r.pop(k, None)
        done.append(what)
        doc["run"]["meta"]["slimmed"] = list(done)
        text = dump(doc)
    size = len(text.encode("utf-8"))
    if size > limit:
        raise ReportError(f"the report is {size:,} bytes even without {', '.join(done)}; the page reads at most "
                          f"{limit:,}: analyse a shorter window or fewer identities")
    return text, done


def config_doc(cfg_dict: dict, baseline: str, page: dict | None = None, by: str = "cli") -> dict:
    """A config JSON: a baseline's configuration (``Config.to_dict()``) and optional page preferences."""
    return envelope(CONFIG_FORMAT, by, baseline=baseline, cfg=cfg_dict, page=page or {})


class ReportError(ValueError):
    pass


def _num(v) -> bool:
    """a finite number, not a bool: the page's isNum"""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise ReportError(msg)


def validate_report(doc, name: str = "the file") -> dict:
    """Check a Report JSON as the page does before opening it; raise ReportError with the reason."""
    _need(isinstance(doc, dict), f"{name}: not a JSON object")
    fmt = doc.get("format")
    if fmt == CONFIG_FORMAT:
        raise ReportError(f"{name}: a config JSON, not a report (drop it on the Data tab to compare and apply it)")
    _need(fmt == RUN_FORMAT, f"{name}: not an entraprint report (format is {fmt!r}, expected {RUN_FORMAT!r})")
    v = doc.get("version")
    _need(isinstance(v, int) and not isinstance(v, bool) and v >= 1, f"{name}: no format version")
    _need(v <= VERSION, f"{name}: written by a newer entraprint (format version {v}); this one reads version {VERSION}")
    run = doc.get("run")
    _need(isinstance(run, dict), f"{name}: no run")
    meta = run.get("meta")
    _need(isinstance(meta, dict), f"{name}: the run has no meta")
    _need(isinstance(meta.get("baseline"), str), f"{name}: the run names no baseline")
    _need(_num(meta.get("at")), f"{name}: the run has no analysis time")
    blocks = run.get("blocks", {})
    _need(isinstance(blocks, dict), f"{name}: blocks is not an object")
    res = run.get("results")
    _need(isinstance(res, list), f"{name}: the run has no results list")
    for i, r in enumerate(res):
        where = f"{name}: session {i + 1}"
        _need(isinstance(r, dict), f"{where} is not an object")
        _need(isinstance(r.get("session_id"), str) and isinstance(r.get("entity"), str), f"{where} has no session_id or entity")
        _need(_num(r.get("start")), f"{where} has no start time")
        _need(isinstance(r.get("types"), list) and isinstance(r.get("signals"), list), f"{where} has no types or signals")
        _need(all(isinstance(t, str) for t in r["types"]), f"{where}: a type is not a string")
        for j, sg in enumerate(r["signals"]):
            _need(isinstance(sg, dict) and isinstance(sg.get("kind"), str), f"{where}: signal {j + 1} is not an object with a kind")
        _need(_num(r.get("nn_score")), f"{where} has no nn_score")
        edges = r.get("edges")
        _need(edges is None or isinstance(edges, list), f"{where}: edges is not a list")
        _need(edges is None or all(isinstance(e, dict) for e in edges), f"{where}: an edge is not an object")
        _need(r.get("cluster") is None or isinstance(r.get("cluster"), dict), f"{where}: cluster is not an object")
        if r["types"]:
            an = r.get("analysis")
            _need(isinstance(an, dict) and _num(an.get("risk_score")),
                  f"{where} is an anomaly without its analysis")
    return doc


def load_report(path) -> dict:
    p = Path(path)
    size = p.stat().st_size
    _need(size <= MAX_BYTES, f"{p.name}: {size:,} bytes; the limit is {MAX_BYTES:,}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ReportError(f"{p.name}: not JSON ({e.msg} at line {e.lineno})") from None
    return validate_report(doc, p.name)
