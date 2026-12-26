"""entraprint's own anomaly detection as Splunk custom search commands.

    `entraprint_data` earliest=-30d@d latest=@d | fields _raw | entraprintbaseline
    `entraprint_data` earliest=-25h@h latest=@h | fields _raw | entraprintdetect recent=3600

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

``entraprintcollect purpose=baseline|live`` is the page's first step, as on fortiprint's page
(Search Splunk, then Build baseline or Analyse): it keeps the parsed records on the search head
for the Splunk user and returns what they hold. ``| entraprintstate action=build`` and
``action=detect`` are the second step, on what was collected (see datasets.py).

``| entraprintstate`` reads a saved baseline for the page: its statistics, its sessions and
vectors, threshold tuning, query by example, and (for admins) new thresholds.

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

from splunklib.searchcommands import (Configuration, GeneratingCommand, Option, ReportingCommand, dispatch,
                                      validators)

from . import datasets, escontext
from .enrich import Context, finish
from .config import Config
from .engine import Records, State, build_baseline, detect, extend_baseline, tune as tune_state
from .ipscan import scan as ip_scan
from .target import Target, TargetError
from .progress import stderr as progress_to_log
from .uidata import BLOCK_PART, state_info, state_sessions, state_tune, ui_rows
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


def kv_counts(records) -> dict:
    """Key Vault and Azure Storage counts for progress lines and rows (datasets.kv_counts, datasets.st_counts)."""
    return {**datasets.kv_counts(records), **datasets.st_counts(records)}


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


def ip_row(r: dict) -> dict:
    """One Threat IPs row (ipstats.py) as a Splunk result: the metrics as fields, all of it in json."""
    return {
        "_time": r["last"], "ip": r["ip"], "threat_verdict": r["threat_verdict"], "threat_risk": r["threat_risk"],
        "verdict": r["verdict"], "risk_score": r["risk_score"], "sign_ins": r["sign_ins"], "successes": r["successes"],
        "failures": r["failures"], "interrupts": r["interrupts"], "blocked": r["blocked"],
        "identities": r["identities"], "account_names_tried": r["account_names_tried"], "baseline": r["baseline"],
        "aggressiveness": r["aggressiveness"], "sessions": r["sessions"], "anomalous_sessions": r["anomalous_sessions"],
        "worst_verdict": r["worst_verdict"], "max_risk": r["max_risk"],
        "attack_techniques": [t for t, _ in r["attack_types"]], "asns": [f"AS{a}" for a in r["asns"]],
        "hosting": r["hosting"], "locations": [x for x, _ in r["locations"]], "first_seen": _iso(r["first"]),
        "last_seen": _iso(r["last"]), "active_days": r["active_days"], "time_to_detect": r["time_to_detect"],
        "time_to_block": r["time_to_block"], "success_after_block": r["success_after_block"],
        "findings": [f["text"] for f in r["findings"]],
        # the IP's CISA ARTEX hits (its own sign-ins) and the known patterns its sessions were named
        "cisa_strength": (r.get("cisa") or {}).get("strength") or None, "patterns": [k for k, _ in r.get("patterns") or ()],
        "json": json.dumps(r, separators=(",", ":")),
    }


def campaign_row(c: dict) -> dict:
    """One campaign (campaigns.py) as a Splunk result: the summary as fields, all of it in json."""
    kc = c["kill_chain"]
    return {
        "_time": c["first_seen"], "campaign": c["id"], "status": c["status"], "label": c["label"],
        "worst_verdict": c["worst_verdict"], "max_risk": c["max_risk"], "sessions": c["sessions"],
        "stages": kc["progression"], "stage_count": len(kc["stages"]), "audits_tied": kc["audits_tied"],
        "identities_targeted": c["identities"]["targeted_total"],
        "identities_compromised": [x["entity"] for x in c["identities"]["compromised"]],
        "ips": [x["ip"] for x in c["ips"]], "asns": [f"AS{x['asn']}" for x in c["asns"]],
        "patterns": [name for _, name, _ in c["patterns"]], "attack_techniques": c["attack"],
        "link_reasons": [f"{x['label']}: {x['value']}" for x in c["links"]],
        "cisa_strength": (c.get("cisa") or {}).get("strength"),
        "first_seen": _iso(c["first_seen"]), "last_seen": _iso(c["last_seen"]),
        "members": [m["session_id"] for m in c["members"]],
        "json": json.dumps(c, separators=(",", ":")),
    }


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
        # the known-pattern library (patternrun.py): best match first, "name (score, confidence)"
        "top_pattern": (a.get("patterns") or [{}])[0].get("id"),
        "patterns": [f"{p['name']} ({p['score']:.2f}, {p['confidence']})" for p in a.get("patterns") or ()],
        "cisa_strength": (a.get("cisa") or {}).get("strength") or None,
        "cisa_ids": (a.get("cisa") or {}).get("ids") or [],
        "campaign": a.get("campaign"),   # campaigns.py: the id of the session's campaign
        # the two-axis classification (classify.py): intent x outcome, the rules that decided and why
        **class_fields(a.get("class")),
        "start": _iso(a["start"]),
        "end": _iso(a["end"]),
        # the session's archetype (archetypes.py): "| search archetype_emerging=1" lists the emerging ones
        **_archetype_fields(a.get("archetype")),
    }


def class_fields(c: dict | None) -> dict:
    """A session's class (classify.py) as Splunk fields."""
    c = c or {}
    return {"class_intent": c.get("intent"), "class_outcome": c.get("outcome"), "class_rule": c.get("rule"),
            "class_confidence": c.get("confidence"), "class_why": list(c.get("why") or ())}


def _archetype_fields(x: dict | None) -> dict:
    x = x or {}
    return {"archetype": x.get("id"), "archetype_label": x.get("label") if x.get("id") else None,
            "archetype_emerging": (1 if x.get("emerging") else 0) if x.get("id") else None}


def _user(cmd) -> str:
    si = getattr(cmd.metadata, "searchinfo", None)
    return getattr(si, "username", None) or getattr(si, "owner", None) or "nobody"


def _dataset_path(cmd, purpose: str) -> Path:
    return datasets.path(state_root(), _user(cmd), purpose)


def _summary_path(p: Path) -> Path:
    return p.with_name(p.name.replace(".pickle.gz", ".json"))


def _baseline_cfg(name: str) -> Config:
    d = state_dir(name)
    if (d / "config.json").exists():
        return Config.from_dict(json.loads((d / "config.json").read_text())["config"])
    return Config()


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

    progress_op = "search"

    def reduce(self, events):
        if getattr(self, "_ep_records", None) is None:
            kc = self.kv_cfg()
            self._ep_records = Records(self.match_cisa(), kv=getattr(kc, "kv", True),
                                       kv_max=getattr(kc, "kv_max_events", None),
                                       st=(kc if isinstance(kc, Config) else True) if getattr(kc, "st", True) else None)
            self._ep_skipped = 0
            # progress lines on stderr: Splunk copies them into the job's search.log as they come
            self.prog = progress_to_log(self.progress_op)
            self.prog.step("read", "Reading and parsing the search's Entra ID, Key Vault and Storage records")
            # the storage fold keeps the addresses the baseline never saw: give it the baseline first
            prime = getattr(self, "prime_state", None)
            if prime is not None:
                try:
                    self._ep_records.prime(prime())
                except Exception:  # a missing or unreadable baseline: work() reports it
                    pass
        # parse each chunk as it arrives: only the parsed sign-ins and audit events are kept
        records, skipped = records_from_events(events)
        self._ep_records.add(records)
        self._ep_skipped += skipped
        r = self._ep_records
        self.prog.note(records=r.records, signins=len(r.signins), audits=len(r.audits), skipped=self._ep_skipped,
                       **kv_counts(r))
        self.prog.tick(r.records)
        if not self._finished:
            return
        yield from self.work(self._ep_records, self._ep_skipped)
        self.prog.finish()

    def match_cisa(self) -> bool:
        """Match the CISA table while parsing (about 4x the parse time). On, except where the
        command reads a saved baseline that turned matching off (entraprintstate cisa=f)."""
        return True

    def kv_cfg(self) -> Config:
        """The settings that decide whether Key Vault records are kept while parsing (Config.kv,
        Config.kv_max_events): a new baseline's defaults here; the named baseline's where the
        command reads or rebuilds one (entraprintstate action=set kv=f then skips them unparsed)."""
        return Config()

    def work(self, records: Records, skipped: int):  # pragma: no cover - overridden
        raise NotImplementedError


@Configuration(requires_preop=False, run_in_preview=False)
class EntraprintBaselineCommand(_Collecting):
    progress_op = "baseline"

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
        aggs = records.aggs(cfg, self.prog)
        if not aggs:
            raise ValueError(f"no Entra ID sign-ins in {records.records} records ({skipped} not JSON): "
                             f"check the entraprint_base macro")
        state = build_baseline(aggs, cfg, prog=self.prog)
        row = {"baseline": self.baseline, "records": records.records, "skipped": skipped, "sessions": len(aggs),
               **kv_counts(records),
               "identities": len({a.entity for a in aggs}), "vectors": len(state.store),
               "first": _iso(aggs[0].start), "last": _iso(max(a.end for a in aggs))}
        if self.tune and len(state.store) >= 10:
            t = tune_state(state, outlier_pct=self.outlier_pct, prog=self.prog)
            state.cfg.outlier_threshold = t["suggested_outlier_threshold"]
            row["tuned"] = 1
        row.update({"outlier_threshold": state.cfg.outlier_threshold,
                    "cluster_threshold": state.cfg.cluster_threshold})
        self.prog.step("save", "Saving the baseline on the search head")
        save_state(state, d)
        row.update({"path": str(d), "seconds": round(time.time() - t0, 1)})
        row["archetypes"] = len((state.ext.get("archetypes") or {}).get("archetypes") or [])  # archetypes.py
        yield row


@Configuration(requires_preop=False, run_in_preview=False)
class EntraprintDetectCommand(_Collecting):
    progress_op = "detect"

    """Score the search's Entra ID sessions against a saved entraprint baseline.

    ##Syntax
    entraprintdetect [baseline=<string>] [recent=<int>] [outlier_threshold=<number>]
    [cluster_threshold=<number>] [min_risk=<int>] [output=alert|ui|ips|campaigns] [threat_ips=<list>]

    ##Description
    Returns one row per OUTLIER or CLUSTER session with the analyst's risk score (0-10),
    verdict, signals and catalogue ids. recent=<seconds> keeps only sessions that ended in
    the last <seconds> of the search's time range (0, the default, keeps them all); with
    output=ips the IPs whose last sign-in falls there, with output=campaigns the campaigns last
    seen there (output=ui ignores it).
    output=ui returns a summary row (session_id="_run") and one row per session, anomalous
    or not, with everything about it as JSON in the field "json". output=ips returns one row per
    client IP of the Threat IPs block (every anomalous IP and the busiest others, ipstats.py),
    with its metrics as fields and the whole row, time lapse included, in "json"; min_risk
    keeps the IPs whose threat risk is at least that. output=campaigns returns one row per campaign
    (campaigns.py: sessions grouped by shared evidence, with the kill chain from their signals and
    AuditLogs), with its summary as fields and the whole campaign in "json"; min_risk keeps the
    campaigns whose highest session risk is at least that.
    threat_ips="a,b,c/24" adds IPs or CIDRs (global; IPv4 at least /16, IPv6 at least /32;
    at most 1000) to the baseline's threat-intelligence list for this run only.
    """
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))
    recent = Option(require=False, default=0, validate=validators.Integer(0))
    outlier_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    cluster_threshold = Option(require=False, validate=validators.Float(-1.0, 1.0))
    min_risk = Option(require=False, default=0, validate=validators.Integer(0, 10))
    output = Option(require=False, default="alert", validate=validators.Set("alert", "ui", "ips", "campaigns"))
    threat_ips = Option(require=False)

    def match_cisa(self) -> bool:
        try:
            return bool(getattr(_baseline_cfg(self.baseline), "cisa", True))
        except Exception:  # a missing or unreadable baseline: work() reports it
            return True

    def kv_cfg(self) -> Config:
        try:
            return _baseline_cfg(self.baseline)
        except Exception:  # a missing or unreadable baseline: work() reports it
            return Config()

    def prime_state(self):
        """The baseline, loaded once before the first record (Records.prime: the storage fold then keeps the
        addresses it never saw); work() reuses it. None when Storage reading is off or there is no baseline."""
        d = state_dir(self.baseline)
        if not getattr(_baseline_cfg(self.baseline), "st", True) or not (d / "config.json").exists():
            return None
        self._ep_state = State.load(d)
        return self._ep_state

    def work(self, records, skipped):
        d = state_dir(self.baseline)
        if not (d / "config.json").exists():
            raise ValueError(f"no entraprint baseline named {self.baseline!r} in {d.parent}: "
                             f"run `entraprintbaseline baseline={self.baseline}` first")
        state = getattr(self, "_ep_state", None) or State.load(d)
        if self.outlier_threshold is not None:
            state.cfg.outlier_threshold = self.outlier_threshold
        if self.cluster_threshold is not None:
            state.cfg.cluster_threshold = self.cluster_threshold
        feed = _run_feed(self.threat_ips, state.cfg)
        aggs = records.aggs(state.cfg, self.prog, state=state)
        report = detect(aggs, state, detail=self.output == "ui", prog=self.prog)
        self.prog.step("triage", f"Triaging {len(report['anomalies']):,} anomalies (heuristic analyst)")
        report = finish(report, Context(state.cfg, state, aggs, records.signins, records.audits, self.prog,
                                        data=feed, kv=records.kv, kv_stats=records.kv_stats,
                                        st=getattr(records, "st", None)))
        if self.output == "ui":
            yield from ui_rows(report, records, skipped, self.baseline)
            return
        # recent=<seconds>: what was active in the last <seconds> of the range (an alert's window):
        # sessions that ended, IPs that signed in, campaigns last seen then
        since = None
        if self.recent and aggs:
            since = (self._search_latest() or max(a.end for a in aggs)) - self.recent
        if self.output == "ips":
            for r in (report.get("blocks", {}).get("ips") or {}).get("rows", []):
                if r["threat_risk"] >= self.min_risk and (since is None or (r.get("last") or 0) > since):
                    yield ip_row(r)
            return
        if self.output == "campaigns":
            for c in (report.get("blocks", {}).get("campaigns") or {}).get("campaigns", []):
                if c["max_risk"] >= self.min_risk and (since is None or (c.get("last_seen") or 0) > since):
                    yield campaign_row(c)
            return
        anomalies = report["anomalies"]
        if since is not None:
            anomalies = [a for a in anomalies if a["end"] > since]
        for a in anomalies:
            if a["analysis"]["risk_score"] >= self.min_risk:
                yield anomaly_row(a)


@Configuration(requires_preop=False, run_in_preview=False)
class EntraprintCollectCommand(_Collecting):
    progress_op = "collect"

    """Collect the search's Entra ID records for the entraprint page's next step.

    ##Syntax
    entraprintcollect purpose=baseline|live [baseline=<string>]

    ##Description
    Parses the records and keeps them on the search head for the user running the search,
    replacing what that user collected before for the same purpose. Returns one row: records,
    sessions, identities, the time span and warnings. The page then builds the baseline from
    purpose=baseline (| entraprintstate action=build) or analyses purpose=live
    (| entraprintstate action=detect). Live sessions are counted with <baseline>'s settings.
    """
    purpose = Option(require=True, validate=validators.Set(*datasets.PURPOSES))
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))

    # live data is scored with the baseline's settings, and a page Build keeps its kv setting: both
    # purposes skip Key Vault records when the baseline has kv off
    kv_cfg = EntraprintDetectCommand.kv_cfg

    def prime_state(self):
        """Live data: <baseline>'s Storage history, before the first record (Records.prime), as entraprintdetect
        and the CLI do, so the page's Analyse (entraprintstate action=detect on what this saves) keeps the same
        new addresses and gives the same storage signals. Only the identity profiles are read (not the
        vectors). None for purpose=baseline, with Storage reading off, or without the baseline."""
        if self.purpose != "live":
            return None
        d = state_dir(self.baseline)
        if not getattr(_baseline_cfg(self.baseline), "st", True) or not (d / "profiles.json").exists():
            return None
        from types import SimpleNamespace
        from .baseline import ProfileStore
        return SimpleNamespace(profiles=ProfileStore.load(d / "profiles.json"))

    def work(self, records, skipped):
        si = self.metadata.searchinfo
        source = {"kind": "splunk", "sid": getattr(si, "sid", None), "user": _user(self),
                  "earliest": _num(getattr(si, "earliest_time", None)), "latest": _num(getattr(si, "latest_time", None)),
                  "at": time.time()}
        p = _dataset_path(self, self.purpose)
        self.prog.step("save", f"Keeping {records.records:,} parsed records on the search head for the next step")
        datasets.save(p, records, skipped, source)
        cfg = _baseline_cfg(self.baseline) if self.purpose == "live" else Config()
        summ = datasets.summary(self.purpose, records, skipped, {**source, "saved": time.time()}, cfg, self.prog)
        summ["timing"] = self.prog.summary()
        _summary_path(p).write_text(json.dumps(summ))
        yield {"_time": source["at"], "purpose": self.purpose, "records": summ["records"], "sessions": summ["sessions"],
               "identities": summ["identities"], "kv_events": summ["kv_events"], "kv_changes": summ["kv_changes"],
               "kv_dropped": summ["kv_dropped"], **datasets.st_counts(records),
               "json": json.dumps(summ)}


def _target(v: str) -> Target:
    """ip=: one address, or up to 16 addresses and CIDR ranges separated by commas."""
    try:
        return Target.parse(v)
    except TargetError as e:
        raise ValueError(f"ip: {e}") from e


@Configuration(requires_preop=False, run_in_preview=False)
class EntraprintIpscanCommand(_Collecting):
    progress_op = "ipscan"

    """Scan one IP address, or up to 16 addresses and CIDR ranges: every session with a sign-in
    from them, with or without a baseline.

    ##Syntax
    entraprintipscan ip=<ip>[,<ip or cidr>...] [compare=<bool>] [baseline=<string>] [output=full|summary]

    ##Description
    Cuts the search's Entra ID records into sessions and keeps those with a sign-in from ip,
    whole. ip is one address, or up to 16 addresses and ranges (IPv4 /16 or narrower, IPv6 /48
    or narrower) separated by commas; several give a combined verdict and a breakdown per range
    and per address seen. Returns a row session_id="_ipscan" with the IP's profile (identities, outcomes,
    error codes, apps, clients, networks, locations), its findings and verdict, and every
    session triaged. compare=t (the default) also scores the sessions against <baseline>
    (OUTLIER, CLUSTER, nearest baseline sessions) and adds the rows of entraprintdetect
    output=ui for them; compare=f needs no baseline and uses only the signals that need no
    history. Search the identities that used the IP (see the page's SPL) so their sessions are
    complete. A long _ipscan JSON (over 60,000 characters) comes in several _ipscan rows whose
    json is {"part", "parts", "text"}: join the texts in part order. output=summary returns one
    _ipscan row whose json is the profile, findings and verdict without the per-session list
    (sessions is then a count), for dashboards and | spath input=json.
    """
    ip = Option(require=True)
    output = Option(require=False, default="full", validate=validators.Set("full", "summary"))
    compare = Option(require=False, default=True, validate=validators.Boolean())
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))

    match_cisa = EntraprintDetectCommand.match_cisa
    kv_cfg = EntraprintDetectCommand.kv_cfg

    def work(self, records, skipped):
        target = _target(self.ip)
        ip = target.label
        state = None
        if self.compare:
            d = state_dir(self.baseline)
            if not (d / "config.json").exists():
                raise ValueError(f"no entraprint baseline named {self.baseline!r}: build one, or scan with compare=f")
            self.prog.step("load-baseline", f"Loading the baseline {self.baseline}")
            state = State.load(d)
        cfg = state.cfg if state is not None else _baseline_cfg(self.baseline)
        aggs = records.aggs(cfg, self.prog, state=state)
        out = ip_scan(aggs, records.signins, target, state, cfg, self.prog, audits=records.audits)
        si = self.metadata.searchinfo
        head = {**out["scan"], "baseline": self.baseline if state is not None else None, "records": records.records,
                "skipped": skipped, "at": time.time(),
                "source": {"kind": "splunk", "sid": getattr(si, "sid", None),
                           "earliest": _num(getattr(si, "earliest_time", None)),
                           "latest": _num(getattr(si, "latest_time", None))}}
        rows = []
        if self.output == "summary":
            head["timing"] = self.prog.summary()
            summ = {k: v for k, v in head.items() if k != "sessions"}
            summ["sessions"] = len(head["sessions"])
            yield {"_time": head["at"], "session_id": "_ipscan", "ip": ip, "verdict": head["verdict"],
                   "risk_score": head["risk_score"], "sessions": len(head["sessions"]),
                   "json": json.dumps(summ, separators=(",", ":"))}
            return
        if out["report"] is not None:
            self.prog.step("output", f"Returning {out['report']['sessions']:,} sessions to the page")
            report = finish(out["report"], Context(state.cfg, state, out.get("aggs") or [], records.signins,
                                                   records.audits, self.prog, mode="ipscan",
                                                   target={"ip": ip, "cidrs": list(target.cidrs)},
                                                   st=getattr(records, "st", None)))
            rows = list(ui_rows(report, records, skipped, self.baseline, {"source": head["source"], "ip": ip}))
        head["timing"] = self.prog.summary()
        first = {"_time": head["at"], "session_id": "_ipscan", "ip": ip, "verdict": head["verdict"],
                 "risk_score": head["risk_score"], "sessions": len(head["sessions"])}
        # a long scan (many sessions, each with its patterns, CISA block and triage) comes in parts
        # of at most BLOCK_PART characters, as a long report block does; the page joins them
        text = json.dumps(head, separators=(",", ":"))
        parts = [text[i:i + BLOCK_PART] for i in range(0, len(text), BLOCK_PART)] or [text]
        for i, t in enumerate(parts):
            yield {**(first if i == 0 else {"session_id": "_ipscan"}),
                   "json": t if len(parts) == 1 else json.dumps({"part": i, "parts": len(parts), "text": t})}
        yield from rows


def _run_feed(text, cfg: Config, learn: bool = False) -> dict:
    """threat_ips=<a,b,c/24>: the run-scoped threat-intelligence feed (the page's ip_intel pre-pass,
    escontext.py). Validated and bounded; added to cfg.threat_ips for this run only. Refused with
    learn=t, so a feed never reaches the baseline. Returns the enrich Context's data."""
    if text is None:
        return {}
    feed = escontext.parse_feed(text)
    if feed and learn:
        raise ValueError("threat_ips is run-scoped: it cannot be combined with learn=t")
    static = list(cfg.threat_ips)
    cfg.threat_ips = escontext.run_threat_ips(static, feed)
    return {"ti_feed": feed, "ti_static": len(static)}


IPS_MAX = 5000  # entraprintstate action=ips


def _num(v) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f > 0 else None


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
    to the baseline (needs admin_all_objects); the scheduled alert then uses them. cisa=f|t
    turns CISA rule indicator matching off or on for that baseline; kv=f|t stops or resumes reading
    Azure Key Vault records (Config.kv), st=f|t Azure Storage records (Config.st; a rebuild with
    mode=replace keeps both settings).

    The page's second step works on what entraprintcollect kept for the user. dataset: one row
    per purpose collected. build: the baseline from purpose=baseline, mode=replace (tuned
    unless autotune=f) or mode=append (new sessions only; the thresholds stay). detect: purpose=live
    against the baseline, as entraprintdetect output=ui, with outlier_threshold= and
    cluster_threshold= for this run only, and learn=t to add the clean sessions to the baseline;
    threat_ips="a,b,c/24" adds threat-intelligence IPs or CIDRs for this run only (not with learn=t).
    ips: the distinct IPs of what was collected for purpose=live, with their sign-ins (at most
    5000, the most used first; "cut" counts the rest), for the page's ip_intel pre-pass.

    patterns: one row per pattern of the known-pattern library the baseline uses (the built-in
    library, merged with the baseline's pattern_file when it has one), with its definition as JSON.

    campaigns: one row per campaign the baseline remembers (state.ext["campaigns"], written by
    action=detect learn=t), newest first: id, first and last seen, runs, sessions, stages, as JSON.
    """
    baseline = Option(require=False, default="default", validate=validators.Match("baseline", NAME.pattern))
    action = Option(require=False, default="info",
                    validate=validators.Set("list", "info", "sessions", "session", "tune", "query", "set",
                                            "dataset", "build", "detect", "patterns", "ips", "campaigns"))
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
    mode = Option(require=False, default="replace", validate=validators.Set("replace", "append"))
    autotune = Option(require=False, default=True, validate=validators.Boolean())
    learn = Option(require=False, default=False, validate=validators.Boolean())
    cisa = Option(require=False, validate=validators.Boolean())
    kv = Option(require=False, validate=validators.Boolean())
    st = Option(require=False, validate=validators.Boolean())
    threat_ips = Option(require=False)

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

    def _patterns(self):
        from .patterns import LIBRARY_VERSION, library_version, load_library
        cfg = _baseline_cfg(self.baseline)  # the config only: no need to load profiles and vectors
        err = None
        try:
            defs = load_library(cfg)
        except (OSError, ValueError) as e:  # as patternrun.score_report: fall back to the built-in library
            err = f"pattern file {cfg.pattern_file}: {e}"
            defs = load_library(None)
        ver = library_version(defs)
        source = (cfg.pattern_file or None) if err is None else None
        for d_ in defs:
            row = {"_time": time.time(), "pattern": d_.id, "name": d_.name, "family": d_.family,
                   "kinds": list(d_.kinds), "mitre": list(d_.mitre), "catalogue": list(d_.catalogue),
                   "max_confidence": d_.max_confidence, "note": d_.note, "version": ver,
                   "builtin": int(ver == LIBRARY_VERSION), "source": source or "",
                   "json": json.dumps(d_.to_dict(), separators=(",", ":"))}
            if err:
                row["error"] = err
            yield row

    def _info(self):
        d, st = self._load()
        info = state_info(self.baseline, d, st)
        yield {"_time": info["built"], "baseline": self.baseline, "json": json.dumps(info)}

    def _sessions(self):
        _, st = self._load()
        for row in state_sessions(st, self.text):
            yield {"_time": row["start"], "session_id": row["session_id"], "json": json.dumps(row, separators=(",", ":"))}

    def _session(self):
        _, st = self._load()
        i = next((n for n, m in enumerate(st.store.meta) if m["session_id"] == self.session_id), None)
        if i is None:
            raise ValueError(f"no session {self.session_id!r} in baseline {self.baseline!r}")
        m = st.store.meta[i]
        yield {"_time": m["start"], "session_id": m["session_id"],
               "json": json.dumps({**m, "vector": [[j, v] for j, v in sorted(st.store.rows[i].items())]})}

    def _tune(self):
        prog = progress_to_log("tune")
        prog.step("load", "Loading the baseline")
        _, st = self._load()
        t = state_tune(st, self.outlier_pct, self.margin, prog)
        prog.finish()
        yield {"_time": time.time(), "json": json.dumps({**t, "timing": prog.summary()})}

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

    def _dataset(self):
        for purpose in datasets.PURPOSES:
            sp = _summary_path(_dataset_path(self, purpose))
            if sp.exists() and _dataset_path(self, purpose).exists():
                summ = json.loads(sp.read_text())
                yield {"_time": summ["source"].get("saved"), "purpose": purpose, "json": json.dumps(summ)}

    def _campaigns(self):
        """The campaigns the baseline remembers (campaigns.py), newest first."""
        from .campaigns import stored_rows
        _, state = self._load()
        for r in stored_rows(state):
            yield {"_time": r.get("last_seen"), "campaign": r.get("id"), "first_seen": _iso(r.get("first_seen") or 0),
                   "last_seen": _iso(r.get("last_seen") or 0), "runs": r.get("runs"), "sessions": r.get("sessions"),
                   "label": r.get("label"), "stages": r.get("stages") or [], "json": json.dumps(r, separators=(",", ":"))}

    def _ips(self):
        """The distinct IPs of the collected live data, the most used first (the ip_intel pre-pass)."""
        records, _, source = datasets.load(_dataset_path(self, "live"))
        n: dict[str, int] = {}
        for si in records.signins:
            if si.ip:
                n[si.ip] = n.get(si.ip, 0) + 1
        ips = sorted(n, key=lambda k: (-n[k], k))
        cap = IPS_MAX
        yield {"_time": time.time(), "json": json.dumps({"ips": [[k, n[k]] for k in ips[:cap]], "total": len(ips),
                                                          "cut": max(0, len(ips) - cap), "source": source})}

    def _build(self):
        t0 = time.time()
        prog = progress_to_log("build")
        prog.step("load", "Loading the records collected by Search Splunk")
        records, skipped, source = datasets.load(_dataset_path(self, "baseline"))
        prog.note(records=records.records, signins=len(records.signins), audits=len(records.audits),
                  **kv_counts(records))
        d = state_dir(self.baseline)
        append = self.mode == "append" and (d / "config.json").exists()
        if append:
            prog.step("load-baseline", f"Loading the baseline {self.baseline!r} to append to")
            state = State.load(d)
            before = len(state.store)
            added = extend_baseline(state, records.aggs(state.cfg, prog, state=state), prog)
        else:
            old = _baseline_cfg(self.baseline)   # a rebuild keeps action=set kv=f and st=f
            cfg = Config(kv=old.kv, st=getattr(old, "st", True))
            aggs = records.aggs(cfg, prog)
            if not aggs:
                raise ValueError(f"no Entra ID sign-ins in the {records.records} collected records: "
                                 f"check the entraprint_base macro and search Splunk again")
            state, before = build_baseline(aggs, cfg, prog=prog), 0
            added = len(state.store)
            if self.autotune and len(state.store) >= 10:
                state.cfg.outlier_threshold = tune_state(state, prog=prog)["suggested_outlier_threshold"]
        prog.step("save", f"Saving {len(state.store):,} vectors and the identity profiles on the search head")
        save_state(state, d)
        prog.finish()
        yield {"_time": time.time(), "baseline": self.baseline, "mode": "append" if append else "replace",
               "records": records.records, "added": added, "before": before, "sessions": len(state.store),
               "identities": len({m["entity"] for m in state.store.meta}),
               "outlier_threshold": state.cfg.outlier_threshold, "cluster_threshold": state.cfg.cluster_threshold,
               "seconds": round(time.time() - t0, 1), "timing": json.dumps(prog.summary()),
               "archetypes": len((state.ext.get("archetypes") or {}).get("archetypes") or [])}

    def _detect(self):
        prog = progress_to_log("detect")
        prog.step("load", "Loading the collected records and the baseline")
        records, skipped, source = datasets.load(_dataset_path(self, "live"))
        prog.note(records=records.records, signins=len(records.signins), audits=len(records.audits),
                  **kv_counts(records))
        d, state = self._load()
        saved = (state.cfg.outlier_threshold, state.cfg.cluster_threshold)
        if self.outlier_threshold is not None:
            state.cfg.outlier_threshold = self.outlier_threshold
        if self.cluster_threshold is not None:
            state.cfg.cluster_threshold = self.cluster_threshold
        static_ti = list(state.cfg.threat_ips)
        feed = _run_feed(self.threat_ips, state.cfg, bool(self.learn))
        aggs = records.aggs(state.cfg, prog, state=state)
        report = detect(aggs, state, learn=self.learn, detail=True, prog=prog)
        prog.step("triage", f"Triaging {len(report['anomalies']):,} anomalies (heuristic analyst)")
        ctx = Context(state.cfg, state, aggs, records.signins, records.audits, prog, learn=bool(self.learn), data=feed,
                      kv=records.kv, kv_stats=records.kv_stats, st=getattr(records, "st", None))
        report = finish(report, ctx)
        # a learning run also saves when the remembered campaigns changed (campaigns.py), with or without new
        # sessions; a re-scored window that was already folded in changes nothing and saves nothing
        if report.get("learned") or (self.learn and ctx.data.get("campaigns_changed")):
            # this run's threshold overrides decide what is clean, but are not saved with it
            prog.step("save", f"Saving the baseline with {report['learned']:,} clean sessions added")
            state.cfg.outlier_threshold, state.cfg.cluster_threshold = saved
            state.cfg.threat_ips = static_ti  # a run-scoped feed is never saved (it is refused with learn anyway)
            save_state(state, d)
        prog.step("output", f"Returning {report['sessions']:,} sessions to the page")
        rows = list(ui_rows(report, records, skipped, self.baseline,
                            {"source": source, "learned": report.get("learned", 0)}))
        prog.finish()
        head = json.loads(rows[0]["json"])
        rows[0]["json"] = json.dumps({**head, "timing": prog.summary()})
        yield from rows

    def _set(self):
        if (self.outlier_threshold is None and self.cluster_threshold is None and self.cisa is None
                and self.kv is None and self.st is None):
            raise ValueError("set needs outlier_threshold=, cluster_threshold=, cisa=, kv= and/or st=")
        if not _admin(self.service):
            raise ValueError("changing a baseline's thresholds, CISA matching, Key Vault or Storage reading needs the "
                             "admin_all_objects capability")
        d = state_dir(self.baseline)
        if not (d / "config.json").exists():
            raise ValueError(f"no entraprint baseline named {self.baseline!r}")
        conf = json.loads((d / "config.json").read_text())
        if self.outlier_threshold is not None:
            conf["config"]["outlier_threshold"] = self.outlier_threshold
        if self.cluster_threshold is not None:
            conf["config"]["cluster_threshold"] = self.cluster_threshold
        if self.cisa is not None:   # CISA rule indicator matching (Config.cisa)
            conf["config"]["cisa"] = bool(self.cisa)
        if self.kv is not None:     # read Azure Key Vault records (Config.kv)
            conf["config"]["kv"] = bool(self.kv)
        if self.st is not None:     # read Azure Storage records (Config.st)
            conf["config"]["st"] = bool(self.st)
        tmp = d / f".config.json.{os.getpid()}"
        tmp.write_text(json.dumps(conf, indent=2))
        tmp.replace(d / "config.json")
        yield {"_time": time.time(), "baseline": self.baseline, "outlier_threshold": conf["config"]["outlier_threshold"],
               "cluster_threshold": conf["config"]["cluster_threshold"], "cisa": conf["config"].get("cisa", True),
               "kv": conf["config"].get("kv", True), "st": conf["config"].get("st", True)}


def main(command: str) -> None:  # pragma: no cover - run by Splunk
    cls = {"entraprintbaseline": EntraprintBaselineCommand, "entraprintdetect": EntraprintDetectCommand,
           "entraprintcollect": EntraprintCollectCommand, "entraprintstate": EntraprintStateCommand,
           "entraprintipscan": EntraprintIpscanCommand}[command]
    dispatch(cls, sys.argv, sys.stdin, sys.stdout)
