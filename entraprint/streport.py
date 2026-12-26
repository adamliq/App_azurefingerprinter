"""Azure Storage: the run-level block (``report["blocks"]["storage"]``, the page's ``run.x.storage``).

A POST step of ``enrich.finish`` after the Key Vault block (it reads the analyst's verdicts). Per-session
storage behaviour is in the sessions' signals (storage.py); this block has what no session holds:

* per account: subscription and resource group, services, callers by authentication type (identities,
  account keys, SAS, local users, anonymous), operations by class and outcome, bytes in and out, the
  anomalous sessions that touched it, Microsoft internal traffic (counted, not judged), the Activity Log
  changes on it, its public-access and Shared Key flags, Defender for Storage alerts and malware scanning
  results, and **silence** (ST-027): an account the baseline saw busy (requests in at least
  ``Config.st_silence_active`` of its hours) with no request for ``Config.st_silence_gap`` at the end of the
  run although the baseline expected at least ``Config.st_silence_min_expected`` in that time;
* per principal or credential: what it did, its sessions, anomalous sessions, worst verdict;
* the Activity Log changes of the run, with their session;
* anonymous access per account, with the sources that hunted for blobs;
* findings (st_silence, st_logging_disabled, st_public_access, st_shared_key_enabled, st_defender_alert,
  st_malware), coverage notes, the catalogue coverage, the parse counters and the caps;
* **context**: Defender for Storage alerts, malware scanning results, health and policy records (the Key
  Vault context machinery; never a verdict), also on the sessions whose principal or address an alert
  names (``st_defender``).

Written when the run has storage records or the baseline has storage history, never otherwise: a run and
baseline without storage records produce the same report as before Storage support. Bounded, JSON-ready.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .enrich import step
from .storage import CHANGE_KINDS, NO_HISTORY_NOTE, _human, _logging_signal, _matches, _transition, history

# Activity Log details that turn a recovery control off (storage._change_signals, st_protection_removed): the
# account row's "recovery" list for the page
RECOVERY_KEYS = ("deleteRetentionPolicy", "containerDeleteRetentionPolicy", "shareDeleteRetentionPolicy",
                 "isVersioningEnabled", "changeFeed", "restorePolicy")
RECOVERY_KINDS = ("immutability_removed", "legal_hold_cleared", "lock_removed")


def recovery_off(kind: str, detail: list) -> list[str]:
    """What a successful Activity Log change turned off among the recovery controls (soft delete, versioning,
    change feed, point-in-time restore, immutability, legal hold, resource lock): [] for anything else."""
    if kind in RECOVERY_KINDS:
        return [CHANGE_KINDS[kind]]
    if kind != "service_write":
        return []
    return [x.split("=", 1)[0] for x in detail
            if x.lower().endswith("=false") and x.split("=", 1)[0].split(".")[0] in RECOVERY_KEYS]

# a Defender for Storage alert's or malware result's own severity -> the run finding's (display only)
DEFENDER_SEV = {"high": 3, "critical": 3, "medium": 2, "low": 1, "informational": 1}
STREPORT_VERSION = 1
ACCOUNTS_MAX = 200
PRINCIPALS_MAX = 300
CHANGES_MAX = 200
CONTEXT_ROWS_MAX = 100
LIST_CAP = 8
SESSION_CONTAINERS_MAX = 20
DEFENDER_WINDOW_S = 2 * 3600

NOT_COVERED = [
    "Object contents and what an application does with the data after reading it: not in the logs",
    "Lifecycle management, inventory, geo-replication and change feed processing: service-initiated, not logged "
    "(a lifecycle rule's deletes are seen only as the rule's Activity Log change, st_lifecycle_delete)",
    "Values written by SetContainerACL and SetBlobServiceProperties (public access level, static website, CORS, "
    "soft delete): not logged; the Activity Log's container and service writes carry them",
    "SAS permissions, expiry and the identity a key or SAS belongs to: not logged; a credential is followed by the "
    "hash of its signing key (identity.tokenHash keyN(...): an account key, or every service / account SAS signed "
    "with it, the SAS signatures counted as its attribute), a user delegation SAS by its delegating principal "
    "(skoid), else by account, type and client",
    "Countries of storage callers: storage logs carry an address only; networks are compared by /24 (or /48)",
    "Data plane requests over Config.st_max_events are counted, not folded; past st_max_buckets the busiest "
    "callers get wider buckets (their bursts measured over 10 minutes to about 21 hours), and only a new caller "
    "when every caller holds one bucket is counted, not folded; past the run's object-hash budget, distinct "
    "objects are estimated and overlaps (read then overwrite) are sampled",
    "An overwrite without a read first (a blind PutBlob over an existing name): the log does not say whether a "
    "write replaced an object",
    "Microsoft internal and trusted-service callers (Config.st_internal_agents) are counted per account, never judged",
    "Defender for Storage alerts and malware scanning results are context (no verdict); alerts that reach only "
    "Defender XDR or Sentinel are not seen",
]


def _sev_rank(v: str | None) -> int:
    return {"likely_malicious": 3, "suspicious": 2, "benign": 1}.get(v or "", 0)


def compact(st: dict) -> dict:
    """A session's storage aggregate for the page (anomalies and results): bounded."""
    conts = sorted(st["containers"].items(), key=lambda kv: (-kv[1]["requests"], kv[0]))
    return {"requests": st["requests"], "activity": st["activity"], "first": st["first"], "last": st["last"],
            "accounts": st["accounts"], "services": st["services"], "auth": st["auth"], "ops": st["ops"],
            "outcomes": st["outcomes"], "bytes_in": st["bytes_in"], "bytes_out": st["bytes_out"],
            "objects_read": st["objects_read"], "objects_written": st["objects_written"],
            "objects_deleted": st["objects_deleted"], "objects_exact": st["objects_exact"],
            "containers": dict(conts[:SESSION_CONTAINERS_MAX]),
            "containers_more": max(0, len(conts) - SESSION_CONTAINERS_MAX) + st["containers_more"],
            "read_burst": st["read_burst"], "bytes_burst": st["bytes_burst"], "list_burst": st["list_burst"],
            "list_then_read": st["list_then_read"], "acct_burst": st["acct_burst"],
            "delete_burst": st["delete_burst"], "overwrite_burst": st["overwrite_burst"],
            "copies": st["copies"], "denied": st["denied"], "denied_then_success": st["denied_then_success"],
            "snapshot_deletes": st["snapshot_deletes"], "exe_uploads": st["exe_uploads"],
            "ips": st["ips"], "ip_count": st["ip_count"], "clients": st["clients"], "keys": st["keys"],
            "tokens": st["tokens"], "samples": st["samples"], "hunt": st["hunt"],
            "changes": st["changes"][:20], "linked": st["linked"]}


def _iso(ts: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _principals_of(a) -> set:
    mine = {str(a.entity).lower(), str(a.display).lower()}
    if a.entity.startswith(("sp:", "kvcaller:")):
        mine.add(a.entity.split(":", 1)[1].lower())
    mine.discard("")
    return mine


def _is_identity(a) -> bool:
    e = a.entity or ""
    return not (e.startswith(("stcred:", "stanon:")) or a.kind in ("cred", "anon"))


def _empty_row(name: str, sub: str, rg: str, ts) -> dict:
    """An account row with no request in the run (an Activity Log change only, or silent all run)."""
    return {"account": name, "subscription": sub, "resource_group": rg, "requests": 0, "services": {}, "auth": {},
            "ops": {}, "outcomes": {}, "bytes_in": 0, "bytes_out": 0, "first": ts, "last": ts, "internal": 0,
            "internal_agents": {}, "anonymous_ok": 0, "anonymous_failed": 0, "denied": 0,
            "callers_by_auth": defaultdict(list), "anomalous_sessions": [], "changes": [], "silence": None,
            "defender": [], "public": False, "shared_key": None, "flags": [], "baseline": None, "recovery": [],
            "timeline": [], "timeline_dropped": 0}


def _baseline(store, name: str, ac: dict) -> dict:
    exp, share = store.account_rate(name, 24)
    return {"callers": len(ac["callers"]), "requests_per_day": round(exp, 1), "active_share": round(share, 3),
            "anonymous_ok": ac["anon_ok"], "shared_key_sessions": ac["shared_key"], "auth": ac["auth"]}


def build(report: dict, ctx) -> dict | None:
    cfg = ctx.cfg
    if not getattr(cfg, "st", True):
        return None
    run = getattr(ctx, "st", None)
    state = ctx.state
    store = getattr(state.profiles, "st", None) if state is not None else None
    hist = bool(store is not None and history(state.profiles))
    aggs = [a for a in ctx.aggs if getattr(a, "st", None)]
    has_run = run is not None and (run.requests or run.changes or run.accounts or run.context())
    if not has_run and not aggs and not hist:
        return None
    by_sid = {a["session_id"]: a for a in report.get("anomalies", [])}
    notes = [] if hist else [NO_HISTORY_NOTE + " (no account silence, and no novelty in the sessions' signals)"]
    if not has_run and not aggs:
        notes.append("no Azure Storage records in this run: check that the StorageRead / StorageWrite / StorageDelete "
                     "diagnostic settings of each service (blob, file, queue, table) stream to the Event Hub")
    stats = dict(run.stats) if run is not None else {}
    caps = Counter({k: v for k, v in stats.items() if k in ("st_dropped", "st_dropped_buckets", "st_accounts_dropped",
                                                              "st_activity_dropped") and v})
    if caps:
        notes.append(f"{sum(caps.values()):,} storage requests or changes over the caps (Config.st_max_events, "
                     "st_max_buckets) were counted, not folded: the sessions they belong to are incomplete")
    if stats.get("st_exact_budget_exhausted"):
        caps["st_exact_budget_exhausted"] = stats["st_exact_budget_exhausted"]
        caps["st_sample_level"] = stats.get("st_sample_level", 0)
        notes.append(f"the run's object-hash budget was spent: distinct objects are estimates and read-then-overwrite "
                     f"counts come from a 1-in-{2 ** stats.get('st_sample_level', 0)} sample of the objects")
    trunc = sum(a.st.get("objects_hashes_more", 0) for a in aggs)
    if trunc:
        caps["st_session_objects"] = trunc   # object hashes over Config.st_session_objects (24 h coverage)

    # ---- per account (the run's tallies: every request, internal and over-the-cap ones included)
    accounts: dict[str, dict] = {}
    tallies = run.accounts if run is not None else {}
    for name, t in sorted(tallies.items(), key=lambda kv: -kv[1]["n"]):
        if len(accounts) >= ACCOUNTS_MAX:
            caps["accounts"] += 1
            continue
        accounts[name] = {"account": name, "subscription": t["sub"], "resource_group": t["rg"],
                          "requests": t["n"], "services": dict(sorted(t["svc"].items())),
                          "auth": dict(sorted(t["auth"].items())), "ops": dict(sorted(t["cls"].items())),
                          "outcomes": dict(sorted(t["out"].items())), "bytes_in": t["bin"], "bytes_out": t["bout"],
                          "first": t["first"], "last": t["last"], "internal": t["internal"],
                          "internal_agents": dict(t["internal_agents"]), "anonymous_ok": t["anon_ok"],
                          "anonymous_failed": t["anon_fail"], "denied": t["denied"],
                          "callers_by_auth": defaultdict(list), "anomalous_sessions": [], "changes": [],
                          "silence": None, "defender": [], "public": False, "shared_key": None, "flags": [],
                          "baseline": None, "recovery": [],
                          # requests per hour by operation class: the newest storage.TIMELINE_HOURS_MAX hours
                          "timeline": [[h, dict(sorted(c.items()))] for h, c in sorted(t.get("tl", {}).items())],
                          "timeline_dropped": t.get("tl_dropped", 0)}
    if store is not None and hist:
        for name, r in accounts.items():
            ac = store.accounts.get(name)
            if ac:
                r["baseline"] = _baseline(store, name, ac)
                r["public"] = bool(ac.get("public"))

    # ---- per principal / credential
    principals: dict[str, dict] = {}
    sess_of: dict[str, list] = defaultdict(list)
    for a in aggs:
        sess_of[a.entity].append(a)
        an = by_sid.get(a.session_id)
        for acct in a.st["accounts"]:
            r = accounts.get(acct)
            if r is None:
                continue
            for au in a.st["auth"]:
                lst = r["callers_by_auth"][au]
                if a.entity not in lst and len(lst) < 50:
                    lst.append(a.entity)
            if an is not None and len(r["anomalous_sessions"]) < 20:
                r["anomalous_sessions"].append(a.session_id)
    for ent, ss in sess_of.items():
        if len(principals) >= PRINCIPALS_MAX:
            caps["principals"] += 1
            continue
        flagged = [by_sid[a.session_id] for a in ss if a.session_id in by_sid]
        worst = max(flagged, key=lambda x: (_sev_rank((x.get("analysis") or {}).get("verdict")),
                                            (x.get("analysis") or {}).get("risk_score") or 0), default=None)
        auth = Counter()
        accts = Counter()
        ops = Counter()
        for a in ss:
            auth.update(a.st["auth"])
            accts.update(a.st["accounts"])
            ops.update(a.st["ops"])
        prof = store.identities.get(ent) if hist else None
        principals[ent] = {
            "entity": ent, "display": ss[0].display, "kind": ss[0].kind, "auth": dict(auth),
            "requests": sum(a.st["requests"] for a in ss), "changes": sum(a.st["activity"] for a in ss),
            "accounts": dict(accts), "ops": dict(ops), "bytes_out": sum(a.st["bytes_out"] for a in ss),
            "bytes_in": sum(a.st["bytes_in"] for a in ss), "objects_read": sum(a.st["objects_read"] for a in ss),
            "objects_deleted": sum(a.st["objects_deleted"] for a in ss),
            "read_burst": max(a.st["read_burst"] for a in ss),
            # the largest Config.st_bulk_window of any of its sessions: what baseline read_max / bytes_max compare to
            "bytes_burst": max(a.st.get("bytes_burst", 0) for a in ss),
            "sessions": [a.session_id for a in ss][:20], "anomalous_sessions": [x["session_id"] for x in flagged][:20],
            "worst_verdict": (worst.get("analysis") or {}).get("verdict") if worst else None,
            "max_risk": (worst.get("analysis") or {}).get("risk_score") if worst else None,
            "signals": sorted({s["kind"] for x in flagged for s in x["signals"] if s["kind"].startswith("st_")}),
            "baseline": ({"sessions": prof["sessions"], "accounts": len(prof["accounts"]), "read_max": prof["read_max"],
                          "bytes_max": prof["bytes_max"]} if prof else None)}

    # ---- Activity Log changes, with their session
    findings: list[dict] = []
    chg_rows = []
    for a in aggs:
        for c in a.st["changes"]:
            if len(chg_rows) >= CHANGES_MAX:
                caps["changes"] += 1
                continue
            row = {"ts": c["ts"], "kind": c["kind"], "what": CHANGE_KINDS.get(c["kind"], c["kind"]), "op": c["op"],
                   "account": c["account"], "scope": c["scope"], "subscription": c["sub"], "resource_group": c["rg"],
                   "container": c["container"], "outcome": c["outcome"], "actor": a.entity, "actor_display": a.display,
                   "ip": c["ip"], "target": c["target_entity"] or c["target"], "detail": c["detail"],
                   "session_id": a.session_id, "anomalous": a.session_id in by_sid}
            chg_rows.append(row)
            r = accounts.get(c["account"])
            if r is None and c["account"] and len(accounts) < ACCOUNTS_MAX:
                r = accounts[c["account"]] = _empty_row(c["account"], c["sub"], c["rg"], c["ts"])
            if r is not None:
                r["changes"].append({k: row[k] for k in ("ts", "what", "actor", "outcome")})
            if c["outcome"] != "ok":
                continue
            if r is not None:
                for w in recovery_off(c["kind"], c["detail"]):
                    if w not in r["recovery"]:
                        r["recovery"].append(w)
            d = " ".join(c["detail"]).lower()
            # findings on a change to the weaker value (storage._transition: the value before the change), as the
            # sessions' signals; the account's flags follow the state
            if c["kind"] == "diag_delete" or (c["kind"] == "diag_write" and _logging_signal(c, c["account"]) is not None):
                lost = _logging_signal(c, c["account"]) if c["kind"] == "diag_write" else None
                findings.append({"kind": "st_logging_disabled", "severity": lost[2] if lost else 3,
                                 "account": c["account"], "ts": c["ts"], "session_id": a.session_id,
                                 "catalogue": ["ST-027"],
                                 "text": (f"Storage logging deleted on {c['account']} ({c['scope']}) by {a.display}"
                                          if lost is None else f"{lost[3]} (by {a.display})")})
            if c["kind"] == "account_write" and "allowblobpublicaccess=true" in d:
                if r is not None:
                    r["public"] = True
                t = _transition(c, "allowBlobPublicAccess", lambda v: v == "true")
                if t and not _matches(getattr(cfg, "st_public_accounts", ()), c["account"]):
                    findings.append({"kind": "st_public_access", "severity": 2, "account": c["account"], "ts": c["ts"],
                                     "session_id": a.session_id, "catalogue": ["ST-009"],
                                     "text": f"{c['account']} opened to public blob access by {a.display}"
                                             + (" (its earlier value is unknown)" if t == "unknown" else "")})
            if c["kind"] == "container_write" and \
                    _transition(c, f"{c['container']}.publicAccess", lambda v: v in ("blob", "container")) and \
                    not _matches(getattr(cfg, "st_public_accounts", ()), c["account"]):
                findings.append({"kind": "st_public_access", "severity": 2, "account": c["account"], "ts": c["ts"],
                                 "session_id": a.session_id, "catalogue": ["ST-010"],
                                 "text": f"Container {c['account']}/{c['container']} made public by {a.display}"})
            if c["kind"] == "account_write" and "allowsharedkeyaccess=true" in d:
                if r is not None:
                    r["shared_key"] = True
                if _transition(c, "allowSharedKeyAccess", lambda v: v == "true"):
                    findings.append({"kind": "st_shared_key_enabled", "severity": 2, "account": c["account"],
                                     "ts": c["ts"], "session_id": a.session_id, "catalogue": ["ST-011"],
                                     "text": f"Shared Key authorization enabled on {c['account']} by {a.display}"})
    chg_rows.sort(key=lambda r: (r["ts"], r["account"], r["kind"]))

    # ---- anonymous access per account
    anonymous = []
    for a in aggs:
        if a.kind != "anon":
            continue
        acct = next(iter(a.st["accounts"]), "")
        anonymous.append({"account": acct, "session_id": a.session_id, "requests": a.st["requests"],
                          "ok": sum(a.st["ok_ops"].values()), "failed": a.st["requests"] - sum(a.st["ok_ops"].values()),
                          "ips": len(a.st["ips"]) if a.st["ip_count"] <= len(a.st["ips"]) else a.st["ip_count"],
                          "hunt": a.st["hunt"], "anomalous": a.session_id in by_sid,
                          "baseline_anonymous": bool(store and hist and (store.accounts.get(acct) or {}).get("anon_ok"))})

    # ---- context: Defender for Storage alerts, malware scanning, health, policy (never a verdict)
    ctx_rows = run.context() if run is not None else []
    defender, malware, health, policy = [], [], [], []
    idx_ip: dict[str, list] = defaultdict(list)
    idx_who: dict[str, list] = defaultdict(list)
    for a in aggs:
        for ip in sorted(set(a.st["ips"]) | set(a.st.get("_ips_ok") or ())):
            idx_ip[ip].append(a)
        for w in _principals_of(a):
            idx_who[w].append(a)
    hits: dict[str, list] = {}
    for c in ctx_rows:
        d = c.to_dict()
        if c.kind == "defender":
            t0, t1 = (c.start or c.ts) - DEFENDER_WINDOW_S, max(c.end or c.ts, c.ts) + DEFENDER_WINDOW_S
            linked = {}
            if not c.dismissed:
                for w in c.principals:
                    for a in idx_who.get(w.lower(), ()):
                        if a.start <= t1 and a.end >= t0:
                            linked.setdefault(a.session_id, f"principal {w}")
                for ip in c.ips:
                    for a in idx_ip.get(ip, ()):
                        if a.start <= t1 and a.end >= t0 and (not c.vault or c.vault in a.st["accounts"]):
                            linked.setdefault(a.session_id, f"ip {ip}")
            d["sessions"] = [{"session_id": s, "why": w} for s, w in sorted(linked.items())][:20]
            for s, w in linked.items():
                lst = hits.setdefault(s, [])
                if len(lst) < 5:
                    lst.append({"title": c.title, "ts": c.ts, "severity": c.severity, "account": c.vault, "why": w,
                                "alert_type": c.alert_type})
            if len(defender) < CONTEXT_ROWS_MAX:
                defender.append(d)
            if c.vault in accounts and len(accounts[c.vault]["defender"]) < 5:
                accounts[c.vault]["defender"].append({"ts": c.ts, "title": c.title, "severity": c.severity,
                                                      "status": c.status, "kind": "defender"})
            if not c.dismissed:
                # context: the alert's own severity on the chip (display only, never a verdict)
                findings.append({"kind": "st_defender_alert", "severity": DEFENDER_SEV.get((c.severity or "").lower(), 1),
                                 "context": True, "account": c.vault, "ts": c.ts,
                                 "catalogue": [], "text": f"Defender for Storage: {c.title} on {c.vault or '?'} "
                                                          f"({c.severity or '?'})"})
        elif c.kind == "malware":
            # the scanned blob's upload session (its name among the session's uploads): display context on its row
            blob = (c.text or "").split(":", 1)[0].strip().lower()
            linked = {}
            if blob and not c.dismissed:
                for a in aggs:
                    names = [n.lower() for n in a.st["exe_names"] + a.st["samples"].get("write", [])]
                    if a.st["accounts"].get(c.vault) and any(n.endswith(blob) or blob.endswith(n) for n in names):
                        linked[a.session_id] = f"uploaded {blob}"
            d["sessions"] = [{"session_id": sid, "why": w} for sid, w in sorted(linked.items())][:20]
            for sid, w in linked.items():
                lst = hits.setdefault(sid, [])
                if len(lst) < 5:
                    lst.append({"title": c.title, "ts": c.ts, "severity": c.severity, "account": c.vault, "why": w,
                                "alert_type": "MalwareScanningResult"})
            if len(malware) < CONTEXT_ROWS_MAX:
                malware.append(d)
            if c.vault in accounts and len(accounts[c.vault]["defender"]) < 5:
                accounts[c.vault]["defender"].append({"ts": c.ts, "title": c.title, "severity": c.severity,
                                                      "status": c.status, "kind": "malware"})
            if (c.status or "").lower() == "malicious" and not c.dismissed:
                # a scan error or a blob not scanned is not malware evidence: context only (the malware list)
                findings.append({"kind": "st_malware", "severity": DEFENDER_SEV.get((c.severity or "").lower(), 2),
                                 "context": True, "account": c.vault, "ts": c.ts, "catalogue": ["ST-024"],
                                 "text": f"Malware scanning: {c.status} {c.text}"})
        elif c.kind in ("service_health", "resource_health"):
            if len(health) < CONTEXT_ROWS_MAX:
                health.append(d)
        elif c.kind == "policy" and len(policy) < CONTEXT_ROWS_MAX:
            policy.append(d)
    ctx.data["st_defender_sessions"] = hits

    # ---- silence: a busy account with no request at the end of the run (ST-027)
    # Judged on the run's storage records only (their first and last time): a run whose storage records span
    # less than st_silence_gap, or that has none (the storage index not searched), says nothing about silence;
    # an account whose services or categories the configuration leaves out is not judged either.
    run_lo = run_hi = None
    for t in tallies.values():
        run_lo = t["first"] if run_lo is None else min(run_lo, t["first"])
        run_hi = t["last"] if run_hi is None else max(run_hi, t["last"])
    cats = run.categories if run is not None else None
    svcs = run.services if run is not None else None
    all_cats = cats is None or all(c.lower() in cats for c in ("StorageRead", "StorageWrite", "StorageDelete"))
    if hist and run_hi is not None and run.requests and run_hi - run_lo >= cfg.st_silence_gap and all_cats:
        gap_h = cfg.st_silence_gap / 3600
        for name, ac in sorted(store.accounts.items()):
            if svcs is not None and ac.get("services") and not set(ac["services"]) & svcs:
                continue
            exp, share = store.account_rate(name, gap_h)
            if exp < cfg.st_silence_min_expected or share < cfg.st_silence_active:
                continue
            last = tallies.get(name, {}).get("last")
            if last is not None and run_hi - last < cfg.st_silence_gap:
                continue
            since = last if last is not None else run_lo
            why = [x for x in chg_rows if x["account"] == name and x["kind"] in ("diag_delete", "diag_write")]
            bad = [c for c in ctx_rows if c.kind == "resource_health" and c.vault == name and c.bad]
            sev = 1 if bad else 2
            exp_all, _ = store.account_rate(name, (run_hi - since) / 3600)
            txt = (f"{name} silent for {(run_hi - since) / 3600:.1f} h at the end of the run"
                   + (", with no request in the whole run" if last is None else "")
                   + f": the baseline expected about {exp_all:.0f} requests in that time")
            if why:
                txt += f"; logging changed by {why[-1]['actor_display']} ({why[-1]['what']})"
            if bad:
                txt += f"; Resource Health: {bad[-1].title or bad[-1].status}"
            sil = {"since": since, "expected": round(exp_all, 1), "hours": round((run_hi - since) / 3600, 1),
                   "absent": last is None, "explained_by_health": bool(bad)}
            if name not in accounts and len(accounts) < ACCOUNTS_MAX:
                # no request in the whole run (logging removed, or the account went dark): a row of its own so
                # the page lists it, with its baseline
                accounts[name] = _empty_row(name, ac.get("sub") or "", ac.get("rg") or "", since)
                accounts[name]["baseline"] = _baseline(store, name, ac)
                accounts[name]["public"] = bool(ac.get("public"))
            if name in accounts:
                accounts[name]["silence"] = sil
            findings.append({"kind": "st_silence", "severity": sev, "account": name, "ts": since or run_hi,
                             "catalogue": ["ST-027"], "text": txt})
    for r in accounts.values():
        r["callers_by_auth"] = {k: v for k, v in sorted(r["callers_by_auth"].items())}
        flags = []
        if r["public"]:
            flags.append("public blob access")
        if r["anonymous_ok"]:
            flags.append("anonymous reads")
        if r["auth"].get("accountkey") or r["auth"].get("sas"):
            flags.append("Shared Key in use")
        if r["silence"]:
            flags.append("silent")
        if r["recovery"]:
            flags.append("recovery controls off")
        r["flags"] = flags
    findings.sort(key=lambda f: (-f["severity"], f["ts"] or 0, f["kind"]))
    totals = {
        "requests": run.requests if run is not None else 0, "changes": len(chg_rows),
        "accounts": len(accounts), "callers": len(principals), "st_sessions": len(aggs),
        "anomalous_sessions": sum(1 for a in aggs if a.session_id in by_sid),
        # sessions of Entra identities (not of a key, SAS, local user or anonymous caller): the page's Principals
        "identity_sessions": sum(1 for a in aggs if _is_identity(a)),
        "identity_anomalous": sum(1 for a in aggs if _is_identity(a) and a.session_id in by_sid),
        "anonymous": sum(r["anonymous_ok"] + r["anonymous_failed"] for r in accounts.values()),
        "internal": sum(r["internal"] for r in accounts.values()),
        "bytes_out": sum(r["bytes_out"] for r in accounts.values()),
        "bytes_in": sum(r["bytes_in"] for r in accounts.values()),
        "defender": len(defender), "malware": len(malware),
    }
    return {
        "version": STREPORT_VERSION, "history": hist, "notes": notes, "totals": totals,
        # the run's storage records, first and last (the page anchors the account timelines at the end)
        "window": {"first": run_lo, "last": run_hi},
        "accounts": sorted(accounts.values(), key=lambda r: (-len(r["anomalous_sessions"]), -r["requests"], r["account"])),
        "principals": sorted(principals.values(), key=lambda p: (-_sev_rank(p["worst_verdict"]), -(p["max_risk"] or 0),
                                                                 -p["requests"], p["entity"])),
        "changes": chg_rows, "anonymous": anonymous, "findings": findings,
        "defender": defender, "malware": malware, "health": health, "policy": policy,
        "coverage": coverage_rows(report, findings), "not_covered": NOT_COVERED,
        "parse": {k: v for k, v in sorted(stats.items()) if not k.startswith("_") and isinstance(v, int)},
        "caps": dict(caps),
    }


def coverage_rows(report: dict, findings: list) -> list[dict]:
    """The catalogue's Storage rows (catalogue.ST_TITLES, ST_COVERAGE) with the signal kinds that cover each and how
    many of the run's sessions and findings carry one."""
    from .catalogue import ST_COVERAGE, ST_SIGNAL_IDS, ST_TITLES
    kinds: dict[str, list[str]] = defaultdict(list)
    for k, ids in ST_SIGNAL_IDS.items():
        for i in ids:
            kinds[i].append(k)
    hits: Counter = Counter()
    for r in report.get("results") or report.get("anomalies") or []:
        ids = set()
        for s in r.get("signals", []):
            if isinstance(s, dict) and s.get("kind", "").startswith("st_"):
                # the rows the signal names (a key from a new network is not ST-002 'listed then used'); the
                # kind's whole list only for a signal without catalogue ids
                cat = s.get("catalogue")
                ids |= {c for c in cat if c.startswith("ST-")} if cat else set(ST_SIGNAL_IDS.get(s["kind"], ()))
        hits.update(ids)
    for f in findings:
        hits.update(set(f.get("catalogue", ())))
    return [{"id": i, "title": t, "priority": prio, "status": ST_COVERAGE[i][0], "how": ST_COVERAGE[i][1],
             "signals": sorted(kinds.get(i, [])), "hits": hits.get(i, 0)} for i, (t, prio) in ST_TITLES.items()]


@step("post", "storage")
def st_step(report: dict, ctx) -> None:
    if not getattr(ctx.cfg, "st", True):
        return
    if ctx.prog is not None and (getattr(ctx, "st", None) is not None or any(getattr(a, "st", None) for a in ctx.aggs)):
        ctx.prog.step("storage", "Azure Storage: accounts, credentials, silence and anonymous access")
    by_id = {a.session_id: a for a in ctx.aggs if getattr(a, "st", None)}
    if by_id:
        for x in report.get("anomalies", []):
            a = by_id.get(x["session_id"])
            if a is not None:
                x["storage"] = compact(a.st)
        for x in report.get("results", []) or []:
            a = by_id.get(x["session_id"])
            if a is not None:
                x["storage"] = compact(a.st)
    block = build(report, ctx)
    if block is not None:
        report["blocks"]["storage"] = block
        hits = ctx.data.pop("st_defender_sessions", None) or {}
        if hits:
            for x in (report.get("anomalies", []), report.get("results", []) or []):
                for row in x:
                    if row["session_id"] in hits:
                        row["st_defender"] = hits[row["session_id"]]


def summary_lines(block: dict | None, n: int = 8) -> list[str]:
    """CLI summary of the block."""
    if not block:
        return []
    t = block["totals"]
    out = [f"{t['requests']:,} storage requests, {t['changes']} Activity Log changes, {t['accounts']} accounts, "
           f"{t['callers']} callers, {t['st_sessions']} sessions ({t['anomalous_sessions']} anomalous), "
           f"{t['anonymous']} anonymous requests, {_human(t['bytes_out'])} read"
           + ("" if block["history"] else "; " + block["notes"][0])]
    for f in block["findings"][:n]:
        out.append(f"  [{f['kind']}] {f['text']}")
    return out
