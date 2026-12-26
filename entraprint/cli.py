"""Command line interface.

  entraprint synth     --out DIR                       generate a demo tenant's Event Hub stream
  entraprint consume   --eventhub NAME --out DIR       receive sign-in logs from Event Hub to JSONL files
  entraprint baseline  LOG... --state DIR              learn normal behaviour
  entraprint tune      --state DIR [--apply]           suggest thresholds from the baseline
  entraprint detect    LOG... --state DIR              hunt outliers + clusters, triage them
                       [--ui-report FILE]              ...and write the run as the page's Report JSON
  entraprint show      LOG... --state DIR [--entity X] print fingerprints (debugging)
  entraprint graph     LOG... --out FILE.cypher        export sessions as Neo4j Cypher
  entraprint export    LOG... --out FILE.json          export session aggregates

LOG files are Event Hub message bodies or records (.json / .jsonl, optionally
.gz), or session aggregates written by `export` (.json with a "sessions" key).
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .aggregate import SessionAgg
from .enrich import Context, finish
from .ipstats import summary_lines
from .config import Config
from .engine import State, build_baseline, detect, to_aggs, tune
from .fingerprint import fingerprint_agg
from .graph import to_cypher
from .parser import read_audits, read_signins
from .sessionize import sessionize


def _cfg_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("sessionization")
    g.add_argument("--idle-gap", type=float, help="seconds without sign-ins that start a new session (default 7200)")
    g.add_argument("--window", type=float, help="seconds after session start to analyse, 0 = all (default 0)")
    g.add_argument("--kinds", choices=["all", "user", "sp"], help="identities to fingerprint (default all)")
    g.add_argument("--hosting-asn", type=int, action="append",
                   help="extra hosting/VPS ASN to treat as suspicious for users (repeatable)")
    _watch_args(p)


def _watch_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("watch lists (detection catalogue SIN-005, SIN-009, SIN-010)")
    g.add_argument("--break-glass", action="append", metavar="UPN",
                   help="emergency-access account: every sign-in is flagged (repeatable)")
    g.add_argument("--privileged", action="append", metavar="UPN|sp:ID",
                   help="privileged identity: its signals weigh more (repeatable)")
    g.add_argument("--threat-ips", metavar="FILE", help="file of threat-intelligence IPs or CIDRs, one per line")
    p.add_argument("--no-cisa", action="store_true",
                   help="do not match CISA rule 261455 (ARTEX) indicators (Config.cisa; on by default)")
    p.add_argument("--no-storage", action="store_true",
                   help="do not read Azure Storage resource logs (Config.st; on by default)")


def _apply_watch(cfg: Config, a: argparse.Namespace) -> Config:
    if getattr(a, "break_glass", None):
        cfg.break_glass = sorted(set(cfg.break_glass) | {x.lower() for x in a.break_glass})
    if getattr(a, "privileged", None):
        cfg.privileged = sorted(set(cfg.privileged) | {x.lower() for x in a.privileged})
    if getattr(a, "threat_ips", None):
        lines = Path(a.threat_ips).read_text(encoding="utf-8").splitlines()
        cfg.threat_ips = sorted({x.split("#", 1)[0].strip() for x in lines} - {""})
    if getattr(a, "no_storage", False):
        cfg.st = False
    if getattr(a, "no_cisa", False):
        cfg.cisa = False
    return cfg


def _apply_cfg(cfg: Config, a: argparse.Namespace) -> Config:
    if getattr(a, "idle_gap", None) is not None:
        cfg.idle_gap = a.idle_gap
    if getattr(a, "window", None) is not None:
        cfg.window = a.window
    if getattr(a, "kinds", None):
        cfg.kinds = a.kinds
    if getattr(a, "hosting_asn", None):
        cfg.hosting_asns = sorted(set(cfg.hosting_asns) | set(a.hosting_asn))
    return _apply_watch(cfg, a)


def _expand(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():  # a `consume` output directory
            out.extend(str(x) for x in sorted(pp.glob("*.json*")))
        else:
            out.append(p)
    return out


def _is_aggregate_file(p: str) -> bool:
    if not p.endswith(".json"):
        return False
    with open(p, encoding="utf-8") as fh:
        head = fh.read(4096)
    return '"sessions"' in head and '"records"' not in head


def _load_aggs(paths: list[str], cfg: Config, records: dict | None = None, state=None) -> list[SessionAgg]:
    """SessionAggs of raw logs and aggregate files. With ``records`` (a dict), the parsed sign-ins and
    audit events of the raw logs are kept in records["signins"] / records["audits"] (for enrich.Context:
    audit events that join no session still tell the steps that AuditLogs were in the run), and the
    Key Vault events in records["kv"] / records["kv_stats"]. Key Vault AuditEvent and Activity Log
    records in the same files join their identities' sessions (keyvault.py); ``state`` is the baseline
    whose app id map resolves Key Vault callers that did not sign in in these files."""
    aggs: list[SessionAgg] = []
    raw = []
    for p in _expand(paths):
        if _is_aggregate_file(p):
            data = json.loads(Path(p).read_text())
            aggs.extend(SessionAgg.from_dict(d) for d in data["sessions"])
        else:
            raw.append(p)
    if raw:
        # AuditLogs streamed to the same Event Hub join the sessions of the identities that made them.
        audits = read_audits(raw, cfg.cisa)
        signins = list(read_signins(raw, cfg.cisa))
        kv, kv_stats = [], {}
        if cfg.kv:
            from .keyvault import resolve_all
            from .parser import read_kv
            kv = read_kv(raw, kv_stats, cfg.kv_max_events)
            prof = state.profiles if state is not None else None
            resolve_all(kv, signins, prof.kv if prof is not None else None,
                        prof.identities if prof is not None else ())
        # Azure Storage: resource logs and storage Activity Log / context records folded as they are read
        # (storage.StRun: bounded buckets, never the records), joined to the identities' sessions or to
        # their credential / anonymous caller (storage.py)
        st_items = []
        if cfg.st:
            from .parser import iter_records, st_category
            from .storage import StRun
            from .storage import resolve_all as st_resolve
            run = StRun(cfg)
            run.prime(getattr(state.profiles, "st", None) if state is not None else None)
            for rec in iter_records(raw):
                k = st_category(rec)
                if k:
                    run.add_record(rec, k)
            if run.requests or run.changes or run.stats:
                prof = state.profiles if state is not None else None
                st_items = st_resolve(run, signins, prof.kv if prof is not None else None,
                                      prof.identities if prof is not None else (), kv)
                if records is not None:
                    records["st"] = run
        if records is not None:
            records.setdefault("signins", []).extend(signins)
            records.setdefault("audits", []).extend(audits)
            records.setdefault("kv", []).extend(kv)
            # counts add; each vault's newest request (over the cap included), its region and the
            # Key Vault context records merge (parser.merge_kv_stats)
            from .parser import merge_kv_stats
            merge_kv_stats(records.setdefault("kv_stats", {}), kv_stats)
        aggs.extend(to_aggs(sessionize(signins, cfg, kv, st_items), cfg, audits, kv,
                            state.profiles.kv if state is not None else None,
                            st_store=getattr(state.profiles, "st", None) if state is not None else None))
    aggs.sort(key=lambda s: (s.start, s.entity))
    return aggs


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def cmd_synth(a):
    from .synth import generate
    b, l = generate(Path(a.out), seed=a.seed)
    print(f"wrote {b} and {l}")


def cmd_consume(a):  # pragma: no cover - needs Azure
    from .eventhub import JsonlSink, consume, make_client
    client = make_client(eventhub=a.eventhub, consumer_group=a.consumer_group, namespace=a.namespace,
                         connection_string=a.connection_string,
                         checkpoint_account_url=a.checkpoint_account_url,
                         checkpoint_container=a.checkpoint_container,
                         checkpoint_connection_string=a.checkpoint_connection_string)
    sink = JsonlSink(a.out, storage=not getattr(a, "no_storage", False))
    print(f"Receiving from {a.eventhub} ({a.consumer_group}) into {a.out}; Ctrl-C to stop")
    try:
        stats = consume(client, sink, starting_position=a.start, max_seconds=a.max_seconds)
    except KeyboardInterrupt:
        stats = sink.stats
    print("done:", dict(stats))


def _pattern_file(cfg: Config, a: argparse.Namespace) -> Config:
    """--patterns FILE: validated now, so a typo fails before any work is done."""
    if getattr(a, "patterns", None):
        from .patterns import load_library
        cfg.pattern_file = str(Path(a.patterns).resolve())
        try:
            load_library(cfg)
        except (OSError, ValueError) as e:  # a missing file, bad JSON or an invalid pattern
            sys.exit(f"entraprint: --patterns {a.patterns}: {e}")
    return cfg


def cmd_patterns(a):
    from .patterns import LIBRARY_VERSION, library_version, load_library
    cfg = _pattern_file(Config(), a)
    defs = load_library(cfg)
    ver = library_version(defs)
    if a.json:
        print(json.dumps({"version": ver, "builtin_version": LIBRARY_VERSION, "source": cfg.pattern_file or None,
                          "patterns": [d.to_dict() for d in defs]}, indent=1, ensure_ascii=False))
        return 0
    for d in defs:
        mitre = ", ".join(m.split(" ", 1)[0] for m in d.mitre) or "-"
        print(f"{d.id:<26} {d.family:<7} {','.join(d.kinds):<16} {d.name}")
        print(f"{'':<26} ATT&CK {mitre}; catalogue {', '.join(d.catalogue) or '-'}")
    print(f"\n{len(defs)} patterns, library version {ver}"
          + (f" (built-in {LIBRARY_VERSION}, with {cfg.pattern_file})" if cfg.pattern_file else ""))
    return 0


def cmd_kv(a):
    """entraprint kv ops: the Key Vault operation classes (keyvault.py) and the operations in each;
    entraprint kv hash NAME...: the "h:" hash Config.kv_hash_names keeps instead of an object name
    (to search a report or the page for a secret whose name is hashed)."""
    from .keyvault import name_hash, op_classes_table
    if a.action == "hash":
        for n in a.names:
            print(f"{name_hash(n)}  {n}")
        return 0
    rows = op_classes_table()
    if a.json:
        print(json.dumps(rows, indent=1))
        return 0
    for r in rows:
        print(f"{r['class'].upper()}: {r['note']}")
        ops = r["operations"]
        for i in range(0, len(ops), 6):
            print("  " + ", ".join(ops[i:i + 6]))
        print()
    print(f"{sum(len(r['operations']) for r in rows)} operations in {len(rows)} classes (matched case-insensitively; "
          "an unknown operation is classed by its suffix: ...Get read, ...List list, ...Delete delete, ...)")
    return 0


def cmd_st(a):
    """entraprint st ops: the Azure Storage operation classes (storage.py) and the operations in each;
    entraprint st hash NAME...: the "h:" hash Config.st_hash_names keeps instead of a container or blob name."""
    from .storage import name_hash, op_classes_table
    if a.action == "hash":
        for n in a.names:
            print(f"{name_hash(n)}  {n}")
        return 0
    rows = op_classes_table()
    if a.json:
        print(json.dumps(rows, indent=1))
        return 0
    for r in rows:
        print(f"{r['class'].upper()}: {r['note']}")
        ops = r["operations"]
        for i in range(0, len(ops), 6):
            print("  " + ", ".join(ops[i:i + 6]))
        print()
    print(f"{sum(len(r['operations']) for r in rows)} operations in {len(rows)} classes (matched case-insensitively; "
          "an unknown operation is classed by its verb: Get/Read read, List list, Put/Set/Create write, Delete delete)")
    return 0


def cmd_classify(a):
    from .classify import rules_doc
    doc = rules_doc()
    if a.json:
        print(json.dumps(doc, indent=1, ensure_ascii=False))
        return 0
    for axis, labels in (("intent", doc["intents"]), ("outcome", doc["outcomes"])):
        print(f"{axis.upper()}: " + ", ".join(f"{k} ({v})" for k, v in labels))
        for r in doc["rules"]:
            if r["axis"] != axis:
                continue
            preds = [f"{k} " + "; ".join(f"{p['what']}:{p['arg']}{'' if p.get('op', '>=') == '>=' and p.get('value', 1) == 1 else ' ' + p.get('op', '>=') + ' ' + str(p.get('value', 1))}" for p in r[k])
                     for k in ("all", "any", "none") if r[k]]
            print(f"  {r['id']:<26} -> {r['class']:<15} {r['confidence']:<7} {' | '.join(preds) or 'always'}")
        print()
    print(f"{len(doc['rules'])} rules, version {doc['version']} (rules format {doc['rules_version']}); "
          "per axis the first rule that holds decides")
    return 0


def cmd_baseline(a):
    cfg = _pattern_file(_apply_cfg(Config(), a), a)
    recs: dict = {}
    aggs = _load_aggs(a.logs, cfg, recs)
    print(f"Sessionized baseline: {len(aggs)} sessions from {len({s.entity for s in aggs})} identities")
    kv_n = sum(1 for s in aggs if s.kv)
    if recs.get("kv"):
        print(f"Key Vault: {len(recs['kv'])} events ({sum(1 for e in recs['kv'] if not e.entity)} without a caller), "
              f"{kv_n} sessions with Key Vault activity")
    if recs.get("st") is not None:
        run = recs["st"]
        st_n = [s for s in aggs if s.st]
        print(f"Azure Storage: {run.requests:,} requests, {len(run.changes)} Activity Log changes, "
              f"{len(run.accounts)} accounts, {len(st_n)} sessions with storage activity "
              f"({sum(1 for s in st_n if s.kind in ('cred', 'anon'))} of credentials or anonymous callers)"
              + (f"; {run.stats.get('st_internal', 0):,} Microsoft internal requests counted, not judged"
                 if run.stats.get("st_internal") else ""))
    state = build_baseline(aggs, cfg, a.embedder)
    state.save(Path(a.state))
    print(f"Baseline stored in {a.state} ({len(state.store)} vectors, embedder={a.embedder})")
    if len(state.store) >= 10:
        t = tune(state)
        print(f"Suggested outlier threshold: {t['suggested_outlier_threshold']} "
              f"(apply with: entraprint tune --apply)")


def cmd_catalogue(a):
    from .catalogue import coverage_markdown
    md = coverage_markdown()
    if a.out:
        Path(a.out).write_text(md, encoding="utf-8")
        print(f"wrote {a.out}")
    else:
        print(md)


def cmd_spl(a):
    from .spl import write
    cfg = _apply_cfg(Config(), a)
    if a.state:  # the thresholds a baseline was built with
        cfg = _apply_cfg(State.load(Path(a.state)).cfg, a)
    dets = write(a.out, cfg, a.index, a.sourcetype, a.id, a.kv_index, a.kv_sourcetype, a.st_index, a.st_sourcetype)
    if not dets:
        print(f"no catalogue id {a.id}")
        return 1
    print(f"wrote {len(dets)} searches to {a.out}/spl" + ("" if a.id else f" and {a.out}/DETECTIONS.md"))
    return 0


def cmd_splunk_app(a):
    from .splunk_app import write_app
    cfg = _apply_cfg(Config(), a)
    if a.state:
        cfg = _apply_cfg(State.load(Path(a.state)).cfg, a)
    root, pkg = write_app(a.out, cfg, a.index, a.sourcetype, kv_index=a.kv_index, kv_sourcetype=a.kv_sourcetype,
                          st_index=a.st_index, st_sourcetype=a.st_sourcetype, st_data=a.st_data)
    print(f"wrote {root}/ and {pkg}")
    return 0


def cmd_tune(a):
    state = State.load(Path(a.state))
    t = tune(state, a.outlier_pct, a.margin)
    print(json.dumps(t, indent=2))
    if a.apply:
        state.cfg.outlier_threshold = t["suggested_outlier_threshold"]
        state.save(Path(a.state))
        print("outlier threshold applied")


def cmd_ipscan(a):
    from .engine import Records
    from .ipscan import scan
    from .parser import iter_records
    from .target import Target, TargetError
    try:
        target = Target.parse(a.ip)
    except TargetError as e:
        sys.exit(f"entraprint ipscan: --ip: {e}")
    state = State.load(Path(a.state)) if a.state else None
    cfg = state.cfg if state is not None else Config()
    recs = Records(cfg.cisa, kv=cfg.kv, kv_max=cfg.kv_max_events, st=cfg if cfg.st else None)
    recs.prime(state)
    recs.add(iter_records(_expand(a.logs)))
    out = scan(recs.aggs(cfg, state=state), recs.signins, target, state, cfg, audits=recs.audits)["scan"]
    p = out["profile"]
    mode = f"against the baseline in {a.state}" if state is not None else "without a baseline"
    print(f"--- IP {out['ip']} ({mode}) ---")
    print(f"{out['verdict'].upper()} risk={out['risk_score']}/10: {p['sign_ins']} sign-ins "
          f"({p['successes']} succeeded, {p['failures']} failed) for {p['identities']} identities"
          + (f", {p['account_names_tried']} unknown account names" if p["account_names_tried"] else "")
          + (f", {_ts(p['first'])}Z -> {_ts(p['last'])}Z" if p["first"] else ""))
    for f in out["findings"]:
        print(f"  * {f['text']}")
    for t in out.get("by_target", []):
        print(f"  {t['cidr']}: {t['addresses']} addresses seen, {t['sign_ins']} sign-ins, {t['identities']} identities, "
              f"{t['sessions']} sessions, {t['verdict'].upper()} risk={t['risk_score']}/10")
    if out.get("addresses"):
        print(f"{out['addresses_seen']} addresses seen" + (f" ({out['addresses_omitted']} not listed)" if out["addresses_omitted"] else "") + ":")
        for r in out["addresses"]:
            print(f"  {r['ip']}: {r['sign_ins']} sign-ins ({r['failures']} failed), {r['identities']} identities, "
                  f"{r['sessions']} sessions, {r['verdict'].upper()} risk={r['risk_score']}/10")
    if out["target"]["partial"]:
        print(f"(a scan never learns; partial, from the scanned records only: {', '.join(out['target']['partial'])}"
              + (f"; without a baseline, not evaluated: {', '.join(out['target']['without_baseline'])}" if state is None else "") + ")")
    print(f"{len(out['sessions'])} sessions with a sign-in from {'it' if target.single else 'them'}"
          + (f", {out['anomalies']} anomalous" if state is not None else "") + ":")
    for x in out["sessions"]:
        an = x["analysis"]
        tag = "+".join(x["types"]) or ("normal" if state is not None else "-")
        nn = f" nn={x['nn_score']}" if x["nn_score"] is not None else ""
        print(f"[{tag}] {x['display'] or x['entity']} @{_ts(x['start'])}Z  from-ip={x['from_ip']['sign_ins']}"
              f"{nn}  risk={an['risk_score']}/10 {an['verdict'].upper()}")
        for sg in x["signals"][:3]:
            print(f"    - {sg['text']}")
        if an.get("pattern"):
            pt = an["pattern"]
            print(f"    pattern: {pt['name']} ({pt['score']:.2f}, {pt['confidence']})")
    if a.report:
        Path(a.report).write_text(json.dumps(out, indent=1, default=str))
        print(f"report written to {a.report}")


def cmd_detect(a):
    state = State.load(Path(a.state))
    cfg = state.cfg
    if a.outlier_threshold is not None:
        cfg.outlier_threshold = a.outlier_threshold
    if a.cluster_threshold is not None:
        cfg.cluster_threshold = a.cluster_threshold
    _apply_watch(cfg, a)
    saved_patterns = cfg.pattern_file
    _pattern_file(cfg, a)   # this run only: not saved with the baseline by --learn
    recs: dict = {}
    parsed = None
    if a.ui_report and not any(_is_aggregate_file(p) for p in _expand(a.logs)):
        # the page's path (entraprintcollect, then action=detect): parsed records, so the run's
        # record count and the enrich steps' sign-ins and audit events are the same as in Splunk
        from .engine import Records
        from .parser import iter_records
        parsed = Records(cfg.cisa, kv=cfg.kv, kv_max=cfg.kv_max_events, st=cfg if cfg.st else None)
        parsed.prime(state)
        parsed.add(iter_records(_expand(a.logs)))
        aggs = parsed.aggs(cfg, state=state)
        recs = {"signins": parsed.signins, "audits": parsed.audits, "kv": parsed.kv, "kv_stats": parsed.kv_stats,
                "st": parsed.st}
    else:
        aggs = _load_aggs(a.logs, cfg, recs, state)
    print("--- Running Anomaly Detection and Classification ---")
    print(f"Searching for nearest neighbours for {len(aggs)} new sessions "
          f"against {len(state.store)} baseline sessions...")
    report = detect(aggs, state, learn=a.learn, detail=bool(a.ui_report))
    report = finish(report, Context(cfg, state, aggs, signins=recs.get("signins", []), audits=recs.get("audits", []),
                                    learn=bool(a.learn), kv=recs.get("kv", []), kv_stats=recs.get("kv_stats", {}),
                                    st=recs.get("st")),
                    a.analyst, a.model)
    outl = [x for x in report["anomalies"] if "OUTLIER" in x["types"]]
    clus = [x for x in report["anomalies"] if "CLUSTER" in x["types"]]
    print(f"Found {len(outl)} potential Outlier anomalies (score < {cfg.outlier_threshold}).")
    print(f"Found {len(clus)} potential Cluster anomalies (cross-identity score > {cfg.cluster_threshold}).")
    cisa_n = sum(1 for x in report["anomalies"] if "CISA" in x["types"])
    if cfg.cisa:
        print(f"Found {cisa_n} CISA indicator anomalies (strong or medium ARTEX hits).")
    print()
    for x in report["anomalies"]:
        an = x["analysis"]
        tag = "+".join(x["types"])
        extra = f" cluster={x['cluster']['id']}({len(x['cluster']['identities'])} identities)" if x.get("cluster") else ""
        who = x["entity"] if x["kind"] == "user" else f"{x['display']} [{x['entity']}]"
        print(f"[{tag}] {who} @{_ts(x['start'])}Z  nn={x['nn_score']}{extra}  "
              f"risk={an['risk_score']}/10 {an['verdict'].upper()}")
        for s in x["signals"][:5]:
            print(f"    - [{s['pillar']}] {s['text']}")
        if an.get("pattern"):
            pt = an["pattern"]
            print(f"    pattern: {pt['name']} ({pt['score']:.2f}, {pt['confidence']})")
        if x.get("class"):
            c = x["class"]
            print(f"    class: {c['intent']} / {c['outcome']} ({c['confidence']}; {c['rule']})")
        print(f"    > {an['summary'][:300]}")
        if an.get("catalogue"):
            print(f"    catalogue: {', '.join(an['catalogue'])}")
    from .classify import matrix_lines
    cls = matrix_lines(report.get("blocks", {}).get("classes"))
    if cls:
        print("\n--- Classes (intent x outcome) ---")
        print("\n".join(cls))
    ips = summary_lines(report.get("blocks", {}).get("ips"))
    if ips:
        print("\n--- Top threat IPs ---")
        print("\n".join(ips))
        if not recs.get("signins") and any(_is_aggregate_file(p) for p in _expand(a.logs)):
            print("  (session aggregates, as `entraprint export` writes them, hold no sign-in records: "
                  "run detect on the raw logs for Threat IPs)")
    from .campaigns import summary_lines as campaign_lines
    camps = campaign_lines(report.get("blocks", {}).get("campaigns"))
    if camps:
        print("\n--- Campaigns ---")
        print("\n".join(camps))
    from .kvreport import summary_lines as kv_lines
    kvl = kv_lines(report.get("blocks", {}).get("keyvault"))
    if kvl:
        print("\n--- Azure Key Vault ---")
        print("\n".join(kvl))
    from .streport import summary_lines as st_lines
    stl = st_lines(report.get("blocks", {}).get("storage"))
    if stl:
        print("\n--- Azure Storage ---")
        print("\n".join(stl))
    from .archetypes import summary_lines as archetype_lines
    arch = archetype_lines(report.get("blocks", {}).get("archetypes"))
    if arch:
        print("\n--- Archetypes: emerging, vanished, drift ---")
        print("\n".join(arch))
    if a.report:
        Path(a.report).write_text(json.dumps({k: v for k, v in report.items() if k != "results"}, indent=2, default=str))
        print(f"\nFull report: {a.report}")
    if a.ui_report:
        # the page's Report JSON (transfer.py): Data > Import opens it read-only
        from . import transfer
        from .uidata import ui_rows
        n = parsed.records if parsed else 0
        rows = ui_rows(report, type("R", (), {"records": n})(), 0, Path(a.state).name,
                       {"source": {"files": [Path(p).name for p in _expand(a.logs)][:50], "cli": True},
                        "learned": report.get("learned", 0)})
        doc = transfer.report_from_rows(rows, label=Path(a.ui_report).stem)
        try:
            text, slimmed = transfer.dumps_report(doc, transfer.MAX_BYTES)
        except transfer.ReportError as e:
            sys.exit(f"entraprint: --ui-report not written: {e}")
        Path(a.ui_report).write_text(text, encoding="utf-8")
        size = len(text.encode("utf-8"))
        print(f"Report for the page: {a.ui_report}, {size / 1e6:.1f} MB (Data > Import in the entraprint app)")
        if slimmed:
            print(f"  over the page's {transfer.MAX_BYTES / 1e6:.0f} MB limit, so it leaves out the {'; '.join(slimmed)}")
    if a.learn:
        cfg.pattern_file = saved_patterns
        state.save(Path(a.state))
        print("Non-anomalous sessions added to the baseline.")
    return 0 if not report["anomalies"] else 2


def cmd_show(a):
    if a.state:
        state = State.load(Path(a.state))
        cfg, profiles = state.cfg, state.profiles
    else:
        from .baseline import ProfileStore
        cfg, profiles = _apply_cfg(Config(), a), ProfileStore()
    for s in _load_aggs(a.logs, cfg):
        if a.entity and a.entity.lower() not in (s.entity.lower(), s.display.lower()):
            continue
        fp = fingerprint_agg(s, profiles, cfg)
        print(f"=== Session {fp.session_id} ({_ts(fp.start)} - {_ts(fp.end)}) ===")
        print(fp.text)
        print()


def _filter(aggs: list[SessionAgg], entity: str | None) -> list[SessionAgg]:
    if not entity:
        return aggs
    e = entity.lower()
    return [s for s in aggs if e in (s.entity.lower(), s.display.lower())]


def cmd_graph(a):
    cfg = _apply_cfg(Config(), a)
    aggs = _filter(_load_aggs(a.logs, cfg), a.entity)
    Path(a.out).write_text(to_cypher(aggs))
    print(f"wrote {len(aggs)} sessions to {a.out} (load with: cypher-shell -f {a.out})")


def cmd_export(a):
    cfg = _apply_cfg(Config(), a)
    aggs = _filter(_load_aggs(a.logs, cfg), a.entity)
    Path(a.out).write_text(json.dumps({"config": cfg.to_dict(), "sessions": [s.to_dict() for s in aggs]}))
    print(f"wrote {len(aggs)} session aggregates to {a.out}")


def cmd_demo_site(args) -> int:
    from .demo_site import write_demo_site
    index = write_demo_site(args.out, seed=args.seed)
    print(f"wrote {index} and {index.parent / 'demo'}/")
    return 0


def cmd_cisa(a):
    from .cisa_compile import main as cisa_main
    return cisa_main(a.args or ["--help"])


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="entraprint", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("synth", help="generate a synthetic tenant's sign-in logs (Event Hub format)")
    s.add_argument("--out", default="sample_data")
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(func=cmd_synth)

    s = sub.add_parser("consume", help="receive Entra ID sign-in logs from Event Hub into hourly JSONL files")
    s.add_argument("--eventhub", required=True, help="event hub name")
    s.add_argument("--namespace", help="fully qualified namespace (NS.servicebus.windows.net), Entra auth")
    s.add_argument("--connection-string", help="Listen connection string (default: $EVENTHUB_CONNECTION_STRING)")
    s.add_argument("--consumer-group", default="$Default")
    s.add_argument("--out", default="signins", help="output directory")
    s.add_argument("--from", dest="start", choices=["latest", "earliest"], default="latest",
                   help="where to start when there is no checkpoint")
    s.add_argument("--checkpoint-account-url", help="https://ACCOUNT.blob.core.windows.net (Entra auth)")
    s.add_argument("--checkpoint-connection-string")
    s.add_argument("--checkpoint-container")
    s.add_argument("--max-seconds", type=float, help="stop after this many seconds")
    s.add_argument("--no-storage", action="store_true",
                   help="drop Azure Storage resource logs and storage Activity Log / Defender records")
    s.set_defaults(func=cmd_consume)

    s = sub.add_parser("baseline", help="build baseline from historical sign-in logs")
    s.add_argument("logs", nargs="+")
    s.add_argument("--state", required=True)
    s.add_argument("--embedder", default="hashing", choices=["hashing", "sentence-transformers", "openai"])
    s.add_argument("--patterns", help="JSON pattern file that overrides/extends the known-pattern library "
                                      "(saved with the baseline: Config.pattern_file)")
    _cfg_args(s)
    s.set_defaults(func=cmd_baseline)

    s = sub.add_parser("tune", help="suggest thresholds from the baseline score distribution")
    s.add_argument("--state", required=True)
    s.add_argument("--outlier-pct", type=float, default=0.5)
    s.add_argument("--margin", type=float, default=0.02)
    s.add_argument("--apply", action="store_true")
    s.set_defaults(func=cmd_tune)

    s = sub.add_parser("catalogue", help="coverage of the Entra ID detection catalogue (AUD/SIN/SPI/COR ids)")
    s.add_argument("--out", help="write the markdown table here")
    s.set_defaults(func=cmd_catalogue)

    s = sub.add_parser("spl", help="generate Splunk searches for the 120 detection-catalogue scenarios, the "
                                    "Azure Key Vault behaviours (KV-0NN) and the Azure Storage behaviours (ST-0NN)")
    s.add_argument("--out", default="splunk", help="output directory (default splunk)")
    s.add_argument("--index", default="azure")
    s.add_argument("--sourcetype", default="mscs:azure:eventhub")
    s.add_argument("--kv-index", help="index of the Key Vault and Activity Log records (default: --index)")
    s.add_argument("--kv-sourcetype", help="their sourcetype (default: --sourcetype); several separated by commas")
    s.add_argument("--st-index", help="index of the Azure Storage records (default: --index; give them their own)")
    s.add_argument("--st-sourcetype", help="their sourcetype (default: --sourcetype); several separated by commas")
    s.add_argument("--id", help="only this catalogue id, e.g. COR-012, KV-004 or ST-013")
    s.add_argument("--state", help="use the thresholds and watch lists of this baseline state")
    _cfg_args(s)
    s.set_defaults(func=cmd_spl)

    s = sub.add_parser("splunk-app", help="package the searches as an installable Splunk app (.spl)")
    s.add_argument("--out", default="splunk/app", help="output directory (default splunk/app)")
    s.add_argument("--index", default="azure", help="default of the entraprint_base macro")
    s.add_argument("--sourcetype", default="mscs:azure:eventhub", help="default of the entraprint_base macro")
    s.add_argument("--kv-index", help="default index of the entraprint_kv macro (Key Vault; default: --index)")
    s.add_argument("--kv-sourcetype", help="default sourcetype of the entraprint_kv macro (default: --sourcetype); "
                                            "several separated by commas")
    s.add_argument("--st-index", help="default index of the entraprint_storage macro (Azure Storage; default: "
                                       "--index; give Storage logs an index of their own)")
    s.add_argument("--st-sourcetype", help="default sourcetype of the entraprint_storage macro (default: "
                                            "--sourcetype); several separated by commas")
    s.add_argument("--no-st-data", dest="st_data", action="store_false",
                   help="write entraprint_data without the Storage resource logs (the engine then reads no Storage "
                        "requests; the Storage alerts still read entraprint_storage)")
    s.add_argument("--state", help="use the thresholds and watch lists of this baseline state")
    _cfg_args(s)
    s.set_defaults(func=cmd_splunk_app)

    s = sub.add_parser("demo-site", help="write the static demo of the Splunk app's page (for GitHub Pages)")
    s.add_argument("--out", default="docs", help="output directory (default docs)")
    s.add_argument("--seed", type=int, default=7, help="synthetic tenant seed (default 7)")
    s.set_defaults(func=cmd_demo_site)

    s = sub.add_parser("detect", help="detect outlier / cluster sessions in new sign-in logs")
    s.add_argument("logs", nargs="+")
    s.add_argument("--state", required=True)
    s.add_argument("--analyst", default="heuristic", choices=["heuristic", "claude"])
    s.add_argument("--model", help="Claude model for --analyst claude (default claude-opus-5-5)")
    s.add_argument("--report", help="write full JSON report here")
    s.add_argument("--ui-report", metavar="FILE",
                   help="also write the run as the page's Report JSON (entraprint-run v1), to open on the Data tab")
    s.add_argument("--learn", action="store_true", help="add non-anomalous sessions to the baseline")
    s.add_argument("--outlier-threshold", type=float)
    s.add_argument("--cluster-threshold", type=float)
    s.add_argument("--patterns", help="JSON pattern file that overrides/extends the known-pattern library (this run)")
    _watch_args(s)
    s.set_defaults(func=cmd_detect)

    s = sub.add_parser("patterns", help="the known-pattern library")
    ps = s.add_subparsers(dest="action", required=True)
    s = ps.add_parser("list", help="list the patterns (with --patterns FILE: the merged library)")
    s.add_argument("--json", action="store_true", help="the definitions as JSON (the --patterns file format)")
    s.add_argument("--patterns", help="JSON pattern file to merge and validate")
    s.set_defaults(func=cmd_patterns)

    s = sub.add_parser("kv", help="Azure Key Vault reference: the operation classes (kv ops)")
    ks = s.add_subparsers(dest="action", required=True)
    s = ks.add_parser("ops", help="list the Key Vault operation classes and the operations in each")
    s.add_argument("--json", action="store_true", help="the table as JSON")
    s.set_defaults(func=cmd_kv)
    s = ks.add_parser("hash", help="the hash kept for an object name when kv_hash_names is on (to search for it)")
    s.add_argument("names", nargs="+", help="secret, key or certificate names")
    s.set_defaults(func=cmd_kv)

    s = sub.add_parser("st", help="Azure Storage reference: the operation classes (st ops)")
    ss = s.add_subparsers(dest="action", required=True)
    s = ss.add_parser("ops", help="list the Azure Storage operation classes and the operations in each")
    s.add_argument("--json", action="store_true", help="the table as JSON")
    s.set_defaults(func=cmd_st)
    s = ss.add_parser("hash", help="the hash kept for a container or blob name when st_hash_names is on")
    s.add_argument("names", nargs="+", help="container or blob names")
    s.set_defaults(func=cmd_st)

    s = sub.add_parser("classify", help="the two-axis classification (intent x outcome)")
    cs = s.add_subparsers(dest="action", required=True)
    s = cs.add_parser("rules", help="list the classification rules, in the order they are tried")
    s.add_argument("--json", action="store_true", help="the rules as JSON")
    s.set_defaults(func=cmd_classify)

    s = sub.add_parser("ipscan", help="every session with a sign-in from one IP (or up to 16 addresses and ranges), "
                                      "with or without a baseline")
    s.add_argument("logs", nargs="+")
    s.add_argument("--ip", required=True, action="append",
                   help="an address or CIDR range (IPv4 /16 or narrower, IPv6 /48 or narrower); repeatable, "
                        "commas allowed; up to 16 in all")
    s.add_argument("--state", help="baseline state directory: score the sessions against it (default: no baseline)")
    s.add_argument("--report", help="write the JSON report here")
    s.set_defaults(func=cmd_ipscan)

    s = sub.add_parser("show", help="print session fingerprints")
    s.add_argument("logs", nargs="+")
    s.add_argument("--state", help="baseline state (enables novelty signals)")
    s.add_argument("--entity", help="UPN, sp:<servicePrincipalId> or display name")
    _cfg_args(s)
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("export", help="export session aggregates as JSON")
    s.add_argument("logs", nargs="+")
    s.add_argument("--out", required=True)
    s.add_argument("--entity")
    _cfg_args(s)
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("graph", help="export sessions as Neo4j Cypher")
    s.add_argument("logs", nargs="+")
    s.add_argument("--out", required=True)
    s.add_argument("--entity")
    _cfg_args(s)
    s.set_defaults(func=cmd_graph)

    s = sub.add_parser("cisa", help="CISA rule indicator tables: compile|check|list|show|test (DESIGN.md)",
                       add_help=False)
    s.add_argument("args", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_cisa)

    a = p.parse_args(argv)
    return a.func(a) or 0


if __name__ == "__main__":
    sys.exit(main())
