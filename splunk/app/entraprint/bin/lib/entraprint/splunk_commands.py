"""entraprint's own anomaly detection as Splunk custom search commands.

    `entraprint_base` earliest=-30d@d latest=@d | fields _raw | entraprintbaseline
    `entraprint_base` earliest=-25h@h latest=@h | fields _raw | entraprintdetect recent=3600

Both are reporting commands: they run on the search head, collect every record the search
returns, and then run the same pipeline as the CLI (sessionize -> fingerprint -> hashing
embedding -> nearest neighbour -> OUTLIER / CLUSTER -> heuristic analyst).

``entraprintbaseline`` builds a baseline from the records, tunes the outlier threshold from
the baseline's own leave-one-out scores and saves the state where ``entraprintdetect`` finds
it: ``$SPLUNK_HOME/var/lib/entraprint/<baseline>/``. The directory has the same files as the
CLI's ``--state`` directory, so a baseline built by the CLI can be copied there, and one
built in Splunk can be read by the CLI.

``entraprintdetect`` loads that state and returns one row per anomalous session. With
``recent=<seconds>`` it returns only sessions that ended in the last <seconds> of the search's
time range: an hourly alert searches 25 hours, so sessions are rebuilt with their context,
and reports only those that ended in the last hour. With ``output=ui`` it returns every
session instead, as JSON, for the app's page (fingerprint, vector, neighbours, connections).

``| entraprintstate`` reads a saved baseline for the page: its statistics, its sessions and
vectors, threshold tuning, query by example, and (for admins) new thresholds.

Splunk's Python has no NumPy; the engine then uses the pure-Python vector code in
``vectors.py``, which gives the same scores.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from splunklib.searchcommands import (Configuration, GeneratingCommand, Option, ReportingCommand, dispatch,
                                      validators)

from .analyst import analyse_all, build_prompt
from .config import Config
from .engine import Records, State, build_baseline, detect, tune as tune_state, tune_scores
from .vectors import SparseRows, f32

NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def state_root() -> Path:
    if os.environ.get("ENTRAPRINT_STATE_DIR"):
        return Path(os.environ["ENTRAPRINT_STATE_DIR"])
    return Path(os.environ.get("SPLUNK_HOME", "/opt/splunk"), "var", "lib", "entraprint")


def state_dir(name: str) -> Path:
    if not NAME.match(name):
        raise ValueError(f"name must be 1-64 letters, digits, '-' or '_', not {name!r}")
    return state_root() / name


def records_from_events(events) -> tuple[list[dict], int]:
    """Entra ID records from Splunk events' _raw: one record per event, or an Event Hub
    message that still holds its {"records": [...]} wrapper. Returns (records, skipped)."""
    out, skipped = [], 0
    for ev in events:
        raw = ev.get("_raw")
        try:
            rec = json.loads(raw) if raw else None
        except ValueError:
            rec = None
        if isinstance(rec, dict) and isinstance(rec.get("records"), list):
            out.extend(r for r in rec["records"] if isinstance(r, dict))
        elif isinstance(rec, dict):
            out.append(rec)
        else:
            skipped += 1
    return out, skipped


def save_state(state: State, d: Path) -> None:
    """Write the state next to the old one, then swap, so a detect search never reads half a state."""
    d.parent.mkdir(parents=True, exist_ok=True)
    tmp = d.with_name(f".{d.name}.new-{os.getpid()}")
    old = d.with_name(f".{d.name}.old-{os.getpid()}")
    shutil.rmtree(tmp, ignore_errors=True)
    state.save(tmp)
    if d.exists():
        d.rename(old)
    tmp.rename(d)
    shutil.rmtree(old, ignore_errors=True)


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def anomaly_row(a: dict) -> dict:
    an = a["analysis"]
    c = a.get("cluster") or {}
    return {
        "_time": a["start"],
        "session_id": a["session_id"],
        "entity": a["entity"],
        "display": a["display"],
        "kind": a["kind"],
        "types": a["types"],
        "nn_score": a["nn_score"],
        "own_history_score": a["own_history_score"],
        "cluster": c.get("id"),
        "cluster_identities": c.get("identities"),
        "risk_score": an["risk_score"],
        "verdict": an["verdict"],
        "summary": an["summary"],
        "signals": [f"[{s['pillar']}] {s['text']}" for s in a["signals"]],
        "catalogue": an.get("catalogue") or [],
        "attack_techniques": an.get("attack_techniques") or [],
        "recommended_actions": an.get("recommended_actions") or [],
        "privileged": int(bool(a.get("privileged"))),
        "start": _iso(a["start"]),
        "end": _iso(a["end"]),
    }


class _Collecting(ReportingCommand):
    """Splunk hands a reporting command its input in chunks of up to maxresultrows records.
    Collect them all, and work once the last chunk has arrived. (splunklib names the command
    after its class, EntraprintDetectCommand -> entraprintdetect.)"""

    def prepare(self):
        # No map phase: ReportingCommand.prepare would announce one (streaming_preop), and
        # Splunk would run `<command> phase="map"` first. Every record goes to the reduce.
        if self.phase != "reduce":
            super().prepare()

    def _search_latest(self) -> float | None:
        try:
            t = float(self.metadata.searchinfo.latest_time)
        except (AttributeError, TypeError, ValueError):
            return None
        return t if t > 0 else None

    def reduce(self, events):
        if getattr(self, "_ep_records", None) is None:
            self._ep_records, self._ep_skipped = Records(), 0
        # parse each chunk as it arrives: only the parsed sign-ins and audit events are kept
        records, skipped = records_from_events(events)
        self._ep_records.add(records)
        self._ep_skipped += skipped
        if not self._finished:
            return
        yield from self.work(self._ep_records, self._ep_skipped)

    def work(self, records: Records, skipped: int):  # pragma: no cover - overridden
        raise NotImplementedError


@Configuration(requires_preop=False, run_in_preview=False)
class EntraprintBaselineCommand(_Collecting):
    """Build and save an entraprint baseline from the search's Entra ID records.

    ##Syntax
    entraprintbaseline [baseline=<string>] [tune=<bool>] [outlier_pct=<number>]

    ##Description
    Sessionizes the records, fingerprints and embeds every session and saves the baseline
    as <baseline> (default "default"). With tune=true (the default) the outlier threshold is
    set from the baseline's own nearest-neighbour scores, as `entraprint tune --apply` does.
    """
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))
    tune = Option(require=False, default=True, validate=validators.Boolean())
    outlier_pct = Option(require=False, default=0.5, validate=validators.Float(0.0, 50.0))

    def work(self, records, skipped):
        t0 = time.time()
        d = state_dir(self.baseline)
        cfg = Config()
        aggs = records.aggs(cfg)
        if not aggs:
            raise ValueError(f"no Entra ID sign-ins in {records.records} records ({skipped} not JSON): "
                             f"check the entraprint_base macro")
        state = build_baseline(aggs, cfg)
        row = {"baseline": self.baseline, "records": records.records, "skipped": skipped, "sessions": len(aggs),
               "identities": len({a.entity for a in aggs}), "vectors": len(state.store),
               "first": _iso(aggs[0].start), "last": _iso(max(a.end for a in aggs))}
        if self.tune and len(state.store) >= 10:
            t = tune_state(state, outlier_pct=self.outlier_pct)
            state.cfg.outlier_threshold = t["suggested_outlier_threshold"]
            row["tuned"] = 1
        row.update({"outlier_threshold": state.cfg.outlier_threshold,
                    "cluster_threshold": state.cfg.cluster_threshold})
        save_state(state, d)
        row.update({"path": str(d), "seconds": round(time.time() - t0, 1)})
        yield row


@Configuration(requires_preop=False, run_in_preview=False)
class EntraprintDetectCommand(_Collecting):
    """Score the search's Entra ID sessions against a saved entraprint baseline.

    ##Syntax
    entraprintdetect [baseline=<string>] [recent=<int>] [outlier_threshold=<number>]
    [cluster_threshold=<number>] [min_risk=<int>] [output=alert|ui]

    ##Description
    Returns one row per OUTLIER or CLUSTER session with the analyst's risk score (0-10),
    verdict, signals and catalogue ids. recent=<seconds> keeps only sessions that ended in
    the last <seconds> of the search's time range (0, the default, keeps them all).
    output=ui returns a summary row (session_id="_run") and one row per session, anomalous
    or not, with everything about it as JSON in the field "json".
    """
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))
    recent = Option(require=False, default=0, validate=validators.Integer(0))
    outlier_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    cluster_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    min_risk = Option(require=False, default=0, validate=validators.Integer(0, 10))
    output = Option(require=False, default="alert", validate=validators.Set("alert", "ui"))

    def work(self, records, skipped):
        d = state_dir(self.baseline)
        if not (d / "config.json").exists():
            raise ValueError(f"no entraprint baseline named {self.baseline!r} in {d.parent}: "
                             f"run `entraprintbaseline baseline={self.baseline}` first")
        state = State.load(d)
        if self.outlier_threshold is not None:
            state.cfg.outlier_threshold = self.outlier_threshold
        if self.cluster_threshold is not None:
            state.cfg.cluster_threshold = self.cluster_threshold
        aggs = records.aggs(state.cfg)
        report = analyse_all(detect(aggs, state, detail=self.output == "ui"), "heuristic")
        if self.output == "ui":
            yield from ui_rows(report, records, skipped, self.baseline)
            return
        anomalies = report["anomalies"]
        if self.recent and aggs:
            latest = self._search_latest() or max(a.end for a in aggs)
            anomalies = [a for a in anomalies if a["end"] > latest - self.recent]
        for a in anomalies:
            if a["analysis"]["risk_score"] >= self.min_risk:
                yield anomaly_row(a)


def ui_rows(report: dict, records: Records, skipped: int, baseline: str):
    """entraprintdetect output=ui: a "_run" row, then one row per session (JSON)."""
    by_id = {a["session_id"]: a for a in report["anomalies"]}
    yield {"session_id": "_run", "json": json.dumps({
        "baseline": baseline, "records": records.records, "skipped": skipped, "sessions": report["sessions"],
        "anomalies": len(by_id), "thresholds": report.get("thresholds"),
        "score_distribution": report.get("score_distribution"), "at": time.time()})}
    for r in report.get("results", []):
        a = by_id.get(r["session_id"])
        if a:
            atype = "CLUSTER" if "CLUSTER" in a["types"] else "OUTLIER"
            r = {**r, "cluster": a.get("cluster"), "analysis": a["analysis"], "related": a.get("related"),
                 "privileged": a.get("privileged"), "features": a.get("features"),
                 "prompt": build_prompt(a, atype)}
        yield {"_time": r["start"], "session_id": r["session_id"], "json": json.dumps(r, separators=(",", ":"))}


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


def _admin(service) -> bool:
    """Does the user running the search hold admin_all_objects (as admin and sc_admin do)?"""
    try:
        body = service.get("authentication/current-context", output_mode="json").body.read()
        caps = json.loads(body)["entry"][0]["content"].get("capabilities", [])
    except Exception:  # noqa: BLE001 - no splunkd to ask: refuse
        return False
    return "admin_all_objects" in caps


@Configuration(distributed=False)
class EntraprintStateCommand(GeneratingCommand):
    """Read an entraprint baseline saved on the search head.

    ##Syntax
    | entraprintstate [baseline=<string>] [action=list|info|sessions|tune|query|set] ...

    ##Description
    list: the saved baselines. info: one row of statistics. sessions: one row per baseline
    session with its sparse vector (text=t adds the fingerprint). session: one baseline
    session (session_id=), with its fingerprint. tune: leave-one-out and
    cross-identity similarity histograms and the suggested outlier threshold (outlier_pct,
    margin). query: the k nearest baseline sessions to session_id=<baseline session> or
    vector=<col:value,...>, with entity=, scope=any|only|exclude, min_score=, after=,
    before= (epoch seconds). set: outlier_threshold= and/or cluster_threshold= are written
    to the baseline (needs admin_all_objects); the scheduled alert then uses them.
    """
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))
    action = Option(require=False, default="info",
                    validate=validators.Set("list", "info", "sessions", "session", "tune", "query", "set"))
    text = Option(require=False, default=False, validate=validators.Boolean())
    outlier_pct = Option(require=False, default=0.5, validate=validators.Float(0.0, 50.0))
    margin = Option(require=False, default=0.02, validate=validators.Float(0.0, 0.5))
    session_id = Option(require=False)
    vector = Option(require=False)
    k = Option(require=False, default=10, validate=validators.Integer(1, 500))
    entity = Option(require=False)
    scope = Option(require=False, default="any", validate=validators.Set("any", "only", "exclude"))
    min_score = Option(require=False, validate=validators.Float(-1.0, 1.0))
    after = Option(require=False, validate=validators.Float())
    before = Option(require=False, validate=validators.Float())
    outlier_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    cluster_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))

    def _load(self) -> tuple[Path, State]:
        d = state_dir(self.baseline)
        if not (d / "config.json").exists():
            raise ValueError(f"no entraprint baseline named {self.baseline!r}: build one with entraprintbaseline")
        return d, State.load(d)

    def generate(self):
        yield from getattr(self, f"_{self.action}")()

    def _list(self):
        root = state_root()
        for d in sorted(root.glob("*")) if root.is_dir() else []:
            if d.name.startswith(".") or not (d / "config.json").exists():
                continue
            meta = json.loads((d / "vectors_meta.json").read_text())
            yield {"_time": (d / "config.json").stat().st_mtime, "baseline": d.name, "sessions": len(meta),
                   "identities": len({m["entity"] for m in meta}), "path": str(d)}

    def _info(self):
        d, st = self._load()
        meta = st.store.meta
        rows = st.store.rows if hasattr(st.store, "rows") else None
        nnz = [len(r) for r in rows] if rows is not None else []
        posting: dict[int, int] = {}
        for r in rows or []:
            for j in r:
                posting[j] = posting.get(j, 0) + 1
        nnz_hist: dict[int, int] = {}
        for n in nnz:
            nnz_hist[n] = nnz_hist.get(n, 0) + 1
        files = {f.name: f.stat().st_size for f in sorted(d.iterdir()) if f.is_file()}
        starts = [m["start"] for m in meta]
        dim = st.store.dim
        info = {
            "baseline": self.baseline, "path": str(d), "built": (d / "config.json").stat().st_mtime,
            "sessions": len(meta), "identities": len({m["entity"] for m in meta}),
            "kinds": {k: sum(1 for m in meta if m.get("kind") == k) for k in sorted({m.get("kind") for m in meta})},
            "from": min(starts) if starts else None, "to": max(starts) if starts else None,
            "profiles": len(st.profiles.identities),
            "embedder": st.embedder_name, "fingerprints": st.fingerprints, "cfg": st.cfg.to_dict(),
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
        yield {"_time": info["built"], "baseline": self.baseline, "json": json.dumps(info)}

    def _sessions(self):
        _, st = self._load()
        for i, m in enumerate(st.store.meta):
            row = {k: m.get(k) for k in ("session_id", "entity", "display", "kind", "start", "signals")}
            row["vector"] = [[j, v] for j, v in sorted(st.store.rows[i].items())]
            if self.text:
                row["text"] = m.get("text")
            yield {"_time": m["start"], "session_id": m["session_id"], "json": json.dumps(row, separators=(",", ":"))}

    def _session(self):
        _, st = self._load()
        i = next((n for n, m in enumerate(st.store.meta) if m["session_id"] == self.session_id), None)
        if i is None:
            raise ValueError(f"no session {self.session_id!r} in baseline {self.baseline!r}")
        m = st.store.meta[i]
        yield {"_time": m["start"], "session_id": m["session_id"],
               "json": json.dumps({**m, "vector": [[j, v] for j, v in sorted(st.store.rows[i].items())]})}

    def _tune(self):
        _, st = self._load()
        if len(st.store) < 10:
            raise ValueError("need at least 10 baseline sessions to tune")
        loo, cross = tune_scores(st)
        t = tune_state(st, self.outlier_pct, self.margin)
        t.update({"loo_hist": _hist(loo), "cross_hist": _hist(cross), "params": {"outlierPct": self.outlier_pct,
                  "margin": self.margin}, "at": time.time(), "current": {"outlier": st.cfg.outlier_threshold,
                  "cluster": st.cfg.cluster_threshold},
                  "cross_identity_nn": {str(k): v for k, v in t["cross_identity_nn"].items()},
                  "loo_nn": {str(k): v for k, v in t["loo_nn"].items()}})
        yield {"_time": time.time(), "json": json.dumps(t)}

    def _query(self):
        _, st = self._load()
        t0 = time.time()
        if self.vector:
            q = {int(a): f32(float(b)) for a, b in (x.split(":") for x in self.vector.split(",") if x)}
        elif self.session_id:
            i = next((n for n, m in enumerate(st.store.meta) if m["session_id"] == self.session_id), None)
            if i is None:
                raise ValueError(f"no session {self.session_id!r} in baseline {self.baseline!r}")
            q = st.store.rows[i]
        else:
            raise ValueError("query needs session_id= or vector=")
        qq = SparseRows([q])
        qq.dim = st.store.dim
        ent = self.entity or (self.session_id or "").rsplit("@", 1)[0] or None
        kw = {"only_entity": ent} if self.scope == "only" else {"exclude_entity": ent} if self.scope == "exclude" else {}
        filtered = self.min_score is not None or self.after is not None or self.before is not None
        hits = st.store.search(qq, k=len(st.store) if filtered else self.k + 1, **kw)[0]
        out = []
        for sc, m in hits:
            if m["session_id"] == self.session_id and not self.vector:
                continue  # the query session itself
            if (self.min_score is not None and sc < self.min_score) or (self.after is not None and m["start"] < self.after) \
                    or (self.before is not None and m["start"] > self.before):
                continue
            out.append({"score": round(sc, 4), "meta": {k: m.get(k) for k in ("session_id", "entity", "display", "start")},
                        "text": m.get("text")})
            if len(out) >= self.k:
                break
        yield {"_time": time.time(), "json": json.dumps({"hits": out, "searched": len(st.store),
                                                          "ms": (time.time() - t0) * 1000, "query": {"nnz": len(q)}})}

    def _set(self):
        if self.outlier_threshold is None and self.cluster_threshold is None:
            raise ValueError("set needs outlier_threshold= and/or cluster_threshold=")
        if not _admin(self.service):
            raise ValueError("changing a baseline's thresholds needs the admin_all_objects capability")
        d = state_dir(self.baseline)
        if not (d / "config.json").exists():
            raise ValueError(f"no entraprint baseline named {self.baseline!r}")
        conf = json.loads((d / "config.json").read_text())
        if self.outlier_threshold is not None:
            conf["config"]["outlier_threshold"] = self.outlier_threshold
        if self.cluster_threshold is not None:
            conf["config"]["cluster_threshold"] = self.cluster_threshold
        tmp = d / f".config.json.{os.getpid()}"
        tmp.write_text(json.dumps(conf, indent=2))
        tmp.replace(d / "config.json")
        yield {"_time": time.time(), "baseline": self.baseline, "outlier_threshold": conf["config"]["outlier_threshold"],
               "cluster_threshold": conf["config"]["cluster_threshold"]}


def main(command: str) -> None:  # pragma: no cover - run by Splunk
    cls = {"entraprintbaseline": EntraprintBaselineCommand, "entraprintdetect": EntraprintDetectCommand,
           "entraprintstate": EntraprintStateCommand}[command]
    dispatch(cls, sys.argv, sys.stdin, sys.stdout)
