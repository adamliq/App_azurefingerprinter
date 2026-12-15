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
and reports only those that ended in the last hour.

Splunk's Python has no NumPy; the engine then uses the pure-Python vector code in
``vectors.py``, which gives the same scores.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from splunklib.searchcommands import Configuration, Option, ReportingCommand, dispatch, validators

from .analyst import analyse_all
from .config import Config
from .engine import Records, State, build_baseline, detect, tune as tune_state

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
    [cluster_threshold=<number>] [min_risk=<int>]

    ##Description
    Returns one row per OUTLIER or CLUSTER session with the analyst's risk score (0-10),
    verdict, signals and catalogue ids. recent=<seconds> keeps only sessions that ended in
    the last <seconds> of the search's time range (0, the default, keeps them all).
    """
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))
    recent = Option(require=False, default=0, validate=validators.Integer(0))
    outlier_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    cluster_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    min_risk = Option(require=False, default=0, validate=validators.Integer(0, 10))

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
        report = analyse_all(detect(aggs, state), "heuristic")
        anomalies = report["anomalies"]
        if self.recent and aggs:
            latest = self._search_latest() or max(a.end for a in aggs)
            anomalies = [a for a in anomalies if a["end"] > latest - self.recent]
        for a in anomalies:
            if a["analysis"]["risk_score"] >= self.min_risk:
                yield anomaly_row(a)


def main(command: str) -> None:  # pragma: no cover - run by Splunk
    cls = {"entraprintbaseline": EntraprintBaselineCommand, "entraprintdetect": EntraprintDetectCommand}[command]
    dispatch(cls, sys.argv, sys.stdin, sys.stdout)
