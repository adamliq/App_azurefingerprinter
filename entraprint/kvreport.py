"""Azure Key Vault: the run-level block (``report["blocks"]["keyvault"]``, the page's ``run.x.keyvault``).

A POST step of ``enrich.finish`` (after ipstats: it reads the analyst's verdicts). Per-session Key
Vault behaviour is in the sessions' signals (keyvault.py); this block has what no session holds:

* per vault: subscription and resource group (from resourceId), callers, operations by class and
  outcome, the anomalous sessions that touched it, and **silence**: a vault the baseline saw busy
  (requests in at least ``Config.kv_silence_active`` of its hours) with no request for
  ``Config.kv_silence_gap`` at the end of the run although the baseline expected at least
  ``Config.kv_silence_min_expected`` requests in that time; the vault's usual callers that kept
  signing in meanwhile, and Activity Log logging changes on it, are named (telemetry loss);
* per principal: what each caller did, its sessions, anomalous sessions, worst verdict;
* the Activity Log changes of the run, with their session;
* **unauthenticated probing** per IP: requests with no identity (401 ``Authentication``) from an
  address that never made an authenticated Key Vault call in the run or the baseline. The Key
  Vault SDKs send one unauthenticated request before every authenticated one (the bearer
  challenge), so a 401 from a workload's own address is not probing;
* findings (kv_silence, kv_logging_disabled, kv_unauth_probing, kv_unapproved_caller,
  kv_policy_recovery), coverage notes (what the block cannot see), the parse counters and the caps;
* **context** from the Activity Log (parser.KvContext; never a verdict): Microsoft Defender alerts on
  a vault (``defender``, also on the vault's row and on every session whose principal or address
  the alert names: ``kv_defender``), Service Health and Resource Health events (``health``: one
  that reports Key Vault degraded or unavailable for the vault, or in its region, during a
  silence downgrades the kv_silence finding and names the event), and Azure Policy non-compliance
  (``policy``: a recovery-control definition, soft delete or purge protection, is the
  kv_policy_recovery finding, severity 1).

The block is written when the run has Key Vault events or the baseline has Key Vault history (a
vault can only fall silent against a history), and never otherwise: a run and baseline without
Key Vault records produce the same report as before Key Vault support. Bounded and JSON-ready.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .config import KV_OP_CLASS_ORDER
from .enrich import step
from .keyvault import ACTIVITY_KINDS, NO_HISTORY_NOTE, client_family, diag_state, history
from .parser import LAST_KEY, kv_context, kv_regions, kv_stats_view

KVREPORT_VERSION = 1
VAULTS_MAX = 200
PRINCIPALS_MAX = 300
CHANGES_MAX = 200
PROBES_MAX = 50
CHALLENGE_S = 10.0             # a 401 then an authenticated request to the same vault/object within this: a challenge
LIST_CAP = 8
SESSION_OBJECTS_MAX = 50       # objects listed in a session's "keyvault" entry
TIMELINE_HOURS_MAX = 336       # hours of a vault's timeline (the page's vault drawer): two weeks
CONTEXT_ROWS_MAX = 100         # Defender alerts, health events and policy results listed in the block (each)
VAULT_CONTEXT_MAX = 5          # of each on a vault's row
SESSION_DEFENDER_MAX = 5       # Defender alerts on one session's row (kv_defender)
DEFENDER_SESSIONS_MAX = 50     # sessions listed on one Defender alert
HEALTH_LOOKBACK_S = 6 * 3600   # a health event this long before a vault's last request can still explain its silence

NOT_COVERED = [
    "Secret use after the read (lateral movement to a database, storage account or another subscription): needs "
    "the destination's authentication logs",
    "Application failures after a secret, key or certificate change (availability, substitution): needs "
    "application telemetry",
    "Request latency and service-side throttling metrics: needs Azure Monitor metrics (only 429s in the "
    "AuditEvent records are seen)",
    "Certificate exportability, criticality and approved callers: needs an inventory (Config.kv_critical and "
    "Config.kv_approved are its stand-ins)",
    "Effective permissions after an access-model change: needs configuration snapshots",
    "Microsoft Defender for Key Vault alerts are read only from the Activity Log's Security category, as context "
    "(no verdict); alerts that reach only Defender XDR or Sentinel are not seen",
    "Managed HSM local RBAC (role assignments inside the HSM) is read as vault configuration, not judged as a "
    "grant; its operation names are unverified",
]


def _sev_rank(v: str | None) -> int:
    return {"likely_malicious": 3, "suspicious": 2, "benign": 1}.get(v or "", 0)


def compact(kv: dict) -> dict:
    """A session's Key Vault aggregate for the page (anomalies and results): bounded."""
    objs = sorted(kv["objects"].values(), key=lambda o: (-(o["ok"] + o["bad"]), o["vault"], o["name"]))
    return {"events": kv["events"], "activity": kv["activity"], "first": kv["first"], "last": kv["last"],
            "ops": kv["ops"], "outcomes": kv["outcomes"],
            "vaults": {k: {x: v[x] for x in ("n", "ok", "sub", "rg", "ops")} for k, v in kv["vaults"].items()},
            "objects": [{k: o[k] for k in ("vault", "kind", "name", "ops", "ok", "bad", "crit")}
                        for o in objs[:SESSION_OBJECTS_MAX]],
            "objects_more": max(0, len(objs) - SESSION_OBJECTS_MAX),
            # the same per vault: a vault's drawer counts only what was left out in that vault
            "objects_more_by_vault": dict(Counter(o["vault"] for o in objs[SESSION_OBJECTS_MAX:])),
            "secrets_read": kv["secrets_read"], "read_burst": kv["read_burst"],
            "list_then_read": kv["list_then_read"], "vault_burst": kv["vault_burst"],
            "denied_then_ok": kv["denied_then_ok"], "crypto": kv["crypto"], "deletes": kv["deletes"],
            "purges": kv["purges"], "writes": kv["writes"][:20], "backups": kv["backups"][:20],
            "ips": kv["ips"], "clients": kv["clients"], "changes": kv["changes"][:20],
            "granted_before": kv["granted_before"]}


def build(report: dict, ctx) -> dict | None:
    cfg = ctx.cfg
    if not getattr(cfg, "kv", True):
        return None
    state = ctx.state
    store = state.profiles.kv if state is not None else None
    hist = bool(store is not None and history(state.profiles))
    events = list(ctx.kv or [])
    aggs = [a for a in ctx.aggs if getattr(a, "kv", None)]
    if not events and not aggs and not hist:
        return None
    by_sid = {a["session_id"]: a for a in report.get("anomalies", [])}
    notes = [] if hist else [NO_HISTORY_NOTE + " (no vault silence, and no novelty in the sessions' signals)"]
    if not events and not aggs:
        notes.append("no Key Vault records in this run: check that AuditEvent diagnostic settings and the Azure "
                     "Activity Log stream to the Event Hub this data comes from")
    dropped = int((ctx.kv_stats or {}).get("kv_dropped", 0) or 0)
    if dropped:
        notes.append(f"{dropped:,} Key Vault requests over the cap (Config.kv_max_events) were counted, not kept: "
                     f"the sessions and vaults they belong to are incomplete (a vault's last request is still "
                     f"known, so it is not reported silent)")
    caps = Counter()

    # ---- per vault
    vaults: dict[str, dict] = {}

    def vault_row(name: str, sub: str = "", rg: str = "") -> dict | None:
        if name not in vaults:
            if len(vaults) >= VAULTS_MAX:
                caps["vaults"] += 1
                return None
            vaults[name] = {"vault": name, "subscription": sub, "resource_group": rg, "events": 0, "activity": 0,
                            "system": 0, "unauthenticated": 0, "ops": Counter(), "outcomes": Counter(),
                            "callers": Counter(), "clients": Counter(), "first": None, "last": None,
                            "anomalous_sessions": [], "changes": [], "silence": None, "hours": defaultdict(Counter),
                            "timeline_dropped": 0}
        r = vaults[name]
        r["subscription"] = r["subscription"] or sub
        r["resource_group"] = r["resource_group"] or rg
        return r

    run_lo = run_hi = None
    for t in [s.ts for s in ctx.signins] + [e.ts for e in events]:
        run_lo = t if run_lo is None else min(run_lo, t)
        run_hi = t if run_hi is None else max(run_hi, t)
    auth_ips = set(store.ips) if store is not None else set()
    # the SDKs' bearer challenge: a 401 followed within seconds by an authenticated request to the same
    # vault (and object): not probing, whatever address (or none) the 401 was logged with
    authed: dict[tuple[str, str], list[float]] = defaultdict(list)
    for e in events:
        if e.source == "kv" and e.entity and e.cls != "system":
            for k in ((e.vault, e.obj), (e.vault, "")):
                if len(authed[k]) < 5000:
                    authed[k].append(e.ts)
    for v in authed.values():
        v.sort()

    def _challenge(e) -> bool:
        import bisect
        ts = authed.get((e.vault, e.obj) if e.obj else (e.vault, ""), ())
        i = bisect.bisect_left(ts, e.ts)
        return i < len(ts) and ts[i] - e.ts <= CHALLENGE_S

    unauth: dict[str, dict] = {}
    challenges = 0
    principals: dict[str, dict] = {}
    changes = []
    for e in events:
        if e.source == "activity":
            if len(changes) < CHANGES_MAX:
                changes.append(e)
            else:
                caps["changes"] += 1
            if e.vault:
                r = vault_row(e.vault, e.sub, e.rg)
                if r is not None:
                    r["activity"] += 1
            continue
        r = vault_row(e.vault, e.sub, e.rg) if e.vault else None
        if r is not None:
            if e.cls == "system":
                r["system"] += 1
                continue
            r["events"] += 1
            r["ops"][e.cls] += 1
            r["outcomes"][e.outcome] += 1
            # the newest TIMELINE_HOURS_MAX hours (an attack or a silence shows at the end): events come in time
            # order (engine.py sorts them), so an hour past the cap drops the oldest hour, counted per vault
            n = timeline_add(r["hours"], e.ts, e.cls)
            if n:
                r["timeline_dropped"] += n
                caps["timeline"] += n
            r["first"] = e.ts if r["first"] is None else min(r["first"], e.ts)
            r["last"] = e.ts if r["last"] is None else max(r["last"], e.ts)
            if e.client:
                r["clients"][client_family(e.client)] += 1
        if e.cls == "system":
            continue
        if e.entity:
            if e.ip:
                auth_ips.add(e.ip)
            if r is not None:
                r["callers"][e.entity] += 1
            pr = principals.get(e.entity)
            if pr is None:
                if len(principals) >= PRINCIPALS_MAX:
                    caps["principals"] += 1
                    continue
                pr = principals[e.entity] = {"entity": e.entity, "display": e.display, "kind": e.kind, "events": 0,
                                             "vaults": Counter(), "ops": Counter(), "outcomes": Counter(),
                                             "ips": Counter()}
            pr["events"] += 1
            pr["vaults"][e.vault] += 1
            pr["ops"][e.cls] += 1
            pr["outcomes"][e.outcome] += 1
            if e.ip:
                pr["ips"][e.ip] += 1
        elif e.outcome == "unauth":
            if r is not None:
                r["unauthenticated"] += 1
            if _challenge(e):
                challenges += 1
                continue
            u = unauth.setdefault(e.ip or "?", {"ip": e.ip or "?", "events": 0, "vaults": Counter(), "objects": set(),
                                                "first": e.ts, "last": e.ts})
            u["events"] += 1
            u["vaults"][e.vault] += 1
            if e.obj and len(u["objects"]) < 64:
                u["objects"].add(e.obj)
            u["first"], u["last"] = min(u["first"], e.ts), max(u["last"], e.ts)

    # sessions (and anomalous ones) per vault and per principal
    sess_of: dict[str, list] = defaultdict(list)
    for a in aggs:
        sess_of[a.entity].append(a)
        an = by_sid.get(a.session_id)
        if an is not None:
            for v in a.kv["vaults"]:
                if v in vaults and len(vaults[v]["anomalous_sessions"]) < 20:
                    vaults[v]["anomalous_sessions"].append(a.session_id)
    for e, pr in principals.items():
        ss = sess_of.get(e, [])
        # breadth for the page: distinct objects in the run, its largest burst, and the baseline's
        prof = store.identities.get(e) if hist else None
        pr["objects"] = len({k for a in ss for k in a.kv["objects"]})
        pr["read_burst"] = max((a.kv["read_burst"] for a in ss), default=0)
        pr["baseline"] = ({"breadth": prof["breadth"], "objects": len(prof["objects"]), "vaults": len(prof["vaults"]),
                           "sessions": prof["sessions"]} if prof else None)
        flagged = [by_sid[a.session_id] for a in ss if a.session_id in by_sid]
        worst = max(flagged, key=lambda x: (_sev_rank(x["analysis"]["verdict"]), x["analysis"]["risk_score"]),
                    default=None)
        pr.update({"sessions": [a.session_id for a in ss][:20], "anomalous_sessions": [x["session_id"] for x in flagged][:20],
                   "worst_verdict": worst["analysis"]["verdict"] if worst else None,
                   "max_risk": worst["analysis"]["risk_score"] if worst else None,
                   "signals": sorted({s["kind"] for x in flagged for s in x["signals"] if s["kind"].startswith("kv_")})})

    # ---- Activity Log changes, with their session
    findings = []
    sid_of = {}
    for a in aggs:
        for c in a.kv["changes"]:
            sid_of[(a.entity, c["ts"], c["kind"])] = a.session_id
    chg_rows = []
    for e in changes:
        sid = sid_of.get((e.entity, e.ts, e.cls))
        row = {"ts": e.ts, "kind": e.cls, "what": ACTIVITY_KINDS.get(e.cls, e.cls), "op": e.op, "vault": e.vault,
               "subscription": e.sub, "resource_group": e.rg, "scope": e.scope, "outcome": e.outcome,
               "actor": e.entity or e.oid or e.appid or "?", "actor_display": e.display, "ip": e.ip,
               "target": e.target_entity or e.target, "targets": [t[1] or t[0] for t in e.targets],
               "detail": list(e.detail), "session_id": sid,
               "anomalous": sid in by_sid if sid else False}
        chg_rows.append(row)
        if e.vault and e.vault in vaults:
            vaults[e.vault]["changes"].append({k: row[k] for k in ("ts", "what", "actor", "outcome")})
        if e.cls == "diag_delete" or (e.cls == "diag_write" and e.outcome == "ok" and diag_state(
                e.detail, store.config.get(e.vault) if hist else None) == "off"):
            findings.append({"kind": "kv_logging_disabled", "severity": 3, "vault": e.vault, "ts": e.ts,
                             "session_id": sid, "text": f"Key Vault audit logging {'deleted' if e.cls == 'diag_delete' else 'turned off'} "
                                                       f"on {e.vault or '?'} by {e.display or e.entity or '?'} "
                                                       f"({', '.join(e.detail[:2])})"})

    # ---- context (parser.KvContext): Defender alerts, health events, policy results; never a verdict
    ctx_rows = kv_context(ctx.kv_stats)
    vault_region = kv_regions(ctx.kv_stats)
    for c in ctx_rows:
        if c.vault and c.regions and c.kind != "service_health":
            vault_region.setdefault(c.vault, c.regions[0])
    health_rows = [c for c in ctx_rows if c.kind in ("service_health", "resource_health")]

    # ---- silence: a busy vault with no request at the end of the run
    if hist and run_hi is not None:
        # each vault's newest request, the ones over the cap included (parser.note_last)
        last_seen: dict[str, float] = dict((ctx.kv_stats or {}).get(LAST_KEY) or {})
        for e in events:
            if e.source == "kv" and e.vault and e.cls != "system":
                last_seen[e.vault] = max(last_seen.get(e.vault, 0.0), e.ts)
        sign_last: dict[str, float] = {}
        for s in ctx.signins:
            sign_last[s.entity] = max(sign_last.get(s.entity, 0.0), s.ts)
        for vname, vp in sorted(store.vaults.items()):
            share, rate = store.vault_rate(vname)
            if share < cfg.kv_silence_active:
                continue
            last = last_seen.get(vname, run_lo)
            gap = run_hi - last
            expected = rate * share * gap / 3600.0
            if gap < cfg.kv_silence_gap or expected < cfg.kv_silence_min_expected:
                continue
            still = sorted(c for c in vp["callers"] if sign_last.get(c, 0) > last)
            logchg = [x for x in chg_rows if x["vault"] == vname and x["kind"] in ("diag_write", "diag_delete")
                      and x["ts"] <= last + 3600]
            sil = {"since": last, "gap_s": round(gap), "expected": round(expected, 1),
                   "active_share": round(share, 2), "rate_per_active_hour": round(rate, 1),
                   "callers_still_signing_in": still[:LIST_CAP], "logging_changes": len(logchg)}
            sev = 3 if (still or logchg) else 2
            text = (f"Key vault {vname} silent for {gap / 3600:.1f} h at the end of the run (the baseline expected "
                    f"about {expected:.0f} requests)"
                    + (f" while {len(still)} of its usual callers kept signing in" if still else "")
                    + (f", after its diagnostic settings were changed" if logchg else ""))
            h, region_unknown = health_for(health_rows, vname, vp.get("sub", ""), vault_region.get(vname, ""),
                                           last, run_hi)
            f = {"kind": "kv_silence", "vault": vname, "ts": last}
            if h is not None:
                # Azure itself reported Key Vault degraded or unavailable for this vault (or in its region)
                # during the gap: the silence is explained, not raised (a logging change keeps it at 2;
                # its kv_logging_disabled finding is a recorded change and is never downgraded)
                sev = 2 if logchg else 1
                sil["health"] = f["health"] = health_ref(h)
                text += (f": Azure reported {health_label(h)}, so the platform, not telemetry loss, likely explains "
                         f"it (downgraded)")
            else:
                text += ": telemetry loss or logging redirected?"
                if region_unknown is not None:
                    text += (f" (Azure reported {health_label(region_unknown)}, but the vault's region is unknown: "
                             f"not used to explain the silence)")
            f.update(severity=sev, text=text)
            r = vault_row(vname, vp.get("sub", ""), vp.get("rg", ""))
            if r is not None:
                r["silence"] = sil
            findings.append(f)

    # ---- unauthenticated probing per IP
    probes = []
    for ip, u in sorted(unauth.items(), key=lambda kv: -kv[1]["events"]):
        if ip in auth_ips:
            continue   # the SDKs' bearer challenge from a caller that also authenticates
        if ip == "?":
            continue   # no address logged: nothing to attribute the requests to (counted in the totals)
        row = {"ip": ip, "events": u["events"], "vaults": dict(u["vaults"].most_common(LIST_CAP)),
               "objects": len(u["objects"]), "first": u["first"], "last": u["last"]}
        if len(probes) < PROBES_MAX:
            probes.append(row)
        else:
            caps["probes"] += 1
        if u["events"] >= cfg.kv_unauth_min or (len(u["vaults"]) >= 2 and u["events"] >= cfg.kv_unauth_min // 2):
            findings.append({"kind": "kv_unauth_probing", "severity": 2 if len(u["vaults"]) < 2 else 3, "ip": ip,
                             "ts": u["first"],
                             "text": f"{u['events']} unauthenticated Key Vault requests from {ip} to "
                                     f"{len(u['vaults'])} vaults ({', '.join(list(u['vaults'])[:3])}), "
                                     f"{len(u['objects'])} object names tried; this address never made an "
                                     f"authenticated Key Vault call"})

    # ---- callers outside the approved inventory (Config.kv_approved)
    approved = {k.lower(): {x.lower() for x in v} for k, v in (getattr(cfg, "kv_approved", {}) or {}).items()}
    for vname, allowed in approved.items():
        r = vaults.get(vname)
        if not r or not allowed:
            continue
        odd = [c for c in r["callers"] if c.lower() not in allowed and c.lower()[3:] not in allowed]
        if odd:
            findings.append({"kind": "kv_unapproved_caller", "severity": 2, "vault": vname,
                             "text": f"Callers of {vname} outside its approved inventory: {', '.join(odd[:LIST_CAP])}"})

    # ---- Azure Policy: a vault non-compliant with a recovery-control definition (soft delete, purge protection)
    seen_pol = set()
    for c in ctx_rows:
        if c.kind != "policy" or not c.recovery or not c.vault or (c.vault, c.policy) in seen_pol:
            continue
        seen_pol.add((c.vault, c.policy))
        findings.append({"kind": "kv_policy_recovery", "severity": 1, "vault": c.vault, "ts": c.ts, "policy": c.policy,
                         "text": f"Azure Policy reports {c.vault} non-compliant with \"{c.policy}\""
                                 + (f" (assignment {c.assignment})" if c.assignment else "")
                                 + ": its recovery controls (soft delete, purge protection) are not as required, so a "
                                   "deleted or purged object may not be recoverable"})

    # ---- Microsoft Defender alerts: the vault, and the sessions whose principal or address the alert names
    defender = [c for c in ctx_rows if c.kind == "defender"]
    sess_defender: dict[str, list] = {}
    def_rows = []
    for c in defender:
        row = defender_row(c)
        if c.ips or c.principals:
            ips, who = set(c.ips), set(c.principals)
            for a in ctx.aggs:
                why = session_match(a, ips, who)
                if not why:
                    continue
                if len(row["sessions"]) < DEFENDER_SESSIONS_MAX:
                    row["sessions"].append(a.session_id)
                lst = sess_defender.setdefault(a.session_id, [])
                if len(lst) < SESSION_DEFENDER_MAX:
                    lst.append({k: row[k] for k in ("ts", "vault", "title", "alert_type", "severity", "status")}
                               | {"match": why})
        if len(def_rows) < CONTEXT_ROWS_MAX:
            def_rows.append(row)
        else:
            caps["defender"] += 1
    ctx.data["kv_defender_sessions"] = sess_defender
    for c in ctx_rows:
        r = vaults.get(c.vault) if c.vault else None
        if r is not None:
            lst = r.setdefault("ctx_" + ("health" if c.kind.endswith("health") else c.kind), [])
            if len(lst) < VAULT_CONTEXT_MAX:
                lst.append(vault_context_ref(c))
    for vname, r in vaults.items():   # regional Service Health events in the vault's region
        reg = vault_region.get(vname)
        for c in health_rows:
            if c.kind == "service_health" and reg and reg in c.regions and (not c.sub or not r["subscription"]
                                                                          or c.sub == r["subscription"]):
                lst = r.setdefault("ctx_health", [])
                if len(lst) < VAULT_CONTEXT_MAX:
                    lst.append(vault_context_ref(c))
    if (ctx.kv_stats or {}).get("context_dropped"):
        notes.append(f"{ctx.kv_stats['context_dropped']:,} Key Vault context records (Defender, health, policy) over "
                     f"the cap were counted, not kept")

    from .catalogue import KV_SIGNAL_IDS
    tech = {"kv_silence": "T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
            "kv_logging_disabled": "T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
            "kv_unauth_probing": "T1595.003 Active Scanning: Wordlist Scanning",
            "kv_unapproved_caller": "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"}
    for f in findings:
        f["catalogue"] = list(KV_SIGNAL_IDS.get(f["kind"], ()))
        f["technique"] = tech.get(f["kind"], "")
    findings.sort(key=lambda f: (-f["severity"], f.get("ts") or 0))
    vrows = []
    for r in sorted(vaults.values(), key=lambda r: (-(r["silence"] is not None), -len(r["anomalous_sessions"]),
                                                    -r["events"], r["vault"])):
        callers = r["callers"]
        vrows.append({**{k: r[k] for k in ("vault", "subscription", "resource_group", "events", "activity", "system",
                                           "unauthenticated", "first", "last", "anomalous_sessions", "silence")},
                      "ops": {c: r["ops"][c] for c in KV_OP_CLASS_ORDER if r["ops"].get(c)},
                      "outcomes": dict(sorted(r["outcomes"].items())),
                      "callers": len(callers), "caller_list": [[c, n] for c, n in callers.most_common(LIST_CAP)],
                      "callers_more": max(0, len(callers) - LIST_CAP),
                      "clients": dict(r["clients"].most_common(LIST_CAP)),
                      "changes": r["changes"][:20],
                      "timeline": [[h, dict(c)] for h, c in sorted(r["hours"].items())],
                      "timeline_dropped": r["timeline_dropped"],
                      "baseline_callers": len(store.vaults[r["vault"]]["callers"]) if hist and r["vault"] in store.vaults else 0,
                      "new_vault": bool(hist and r["vault"] not in store.vaults),
                      # context (parser.KvContext): the vault's region when a record named it, its Defender
                      # alerts, health events (its own and its region's) and policy non-compliance
                      "region": vault_region.get(r["vault"], ""),
                      "defender": r.get("ctx_defender", []), "health": r.get("ctx_health", []),
                      "policy": r.get("ctx_policy", [])})
    prows = []
    for pr in sorted(principals.values(), key=lambda p: (-_sev_rank(p["worst_verdict"]), -(p["max_risk"] or 0),
                                                        -p["events"], p["entity"])):
        prows.append({**{k: pr.get(k) for k in ("entity", "display", "kind", "events", "sessions", "anomalous_sessions",
                                                "worst_verdict", "max_risk", "signals", "objects", "read_burst", "baseline")},
                      "vaults": dict(pr["vaults"].most_common(LIST_CAP)),
                      "ops": {c: pr["ops"][c] for c in KV_OP_CLASS_ORDER if pr["ops"].get(c)},
                      "outcomes": dict(sorted(pr["outcomes"].items())),
                      "ips": dict(pr["ips"].most_common(4))})
    data_plane = sum(1 for e in events if e.source == "kv" and e.cls != "system")
    return {
        "version": KVREPORT_VERSION, "available": True, "history": hist,
        "baseline": {"vaults": len(store.vaults), "identities": len(store.identities),
                     "first": store.first, "last": store.last} if hist else None,
        "window": {"first": run_lo, "last": run_hi},
        "totals": {"events": data_plane, "activity": sum(1 for e in events if e.source == "activity"),
                   "system": sum(1 for e in events if e.cls == "system"),
                   "unauthenticated": sum(u["events"] for u in unauth.values()) + challenges,
                   "bearer_challenges": challenges,
                   "vaults": len(vaults), "principals": len(principals), "kv_sessions": len(aggs),
                   "anomalous_sessions": sum(1 for a in aggs if a.session_id in by_sid),
                   "findings": len(findings),
                   "defender": len(defender), "health": len(health_rows),
                   "policy": sum(1 for c in ctx_rows if c.kind == "policy")},
        "findings": findings[:100],
        "vaults": vrows, "principals": prows, "changes": chg_rows, "probing": probes,
        "defender": def_rows,
        "health": [c.to_dict() for c in health_rows[-CONTEXT_ROWS_MAX:]],
        "policy": [c.to_dict() for c in ctx_rows if c.kind == "policy"][:CONTEXT_ROWS_MAX],
        "notes": notes, "not_covered": NOT_COVERED,
        "coverage": coverage_rows(report, findings),
        "parse": kv_stats_view(ctx.kv_stats),
        "caps": dict(caps),
    }


def _iso(ts: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def health_label(c) -> str:
    """'Resource Health: kv-x Unavailable at 2026-...' / 'Service Health: <title> (australiaeast) at ...'."""
    if c.kind == "resource_health":
        st = c.status if c.bad else f"{c.previous} until {c.status}"
        return f"Resource Health \"{c.title or c.vault}\" ({c.vault} {st}) at {_iso(c.ts)}"
    return f"Service Health \"{c.title}\" ({', '.join(c.regions) or 'no region'}, {c.status}) at {_iso(c.ts)}"


def health_ref(c) -> dict:
    return {"kind": c.kind, "ts": c.ts, "title": c.title, "status": c.status, "regions": list(c.regions),
            "vault": c.vault, "tracking": c.tracking, "text": health_label(c)}


def health_for(rows: list, vault: str, sub: str, region: str, last: float, end: float):
    """(the health event that explains a vault's silence from ``last`` to ``end``, a regional event that
    would have if the vault's region were known). Explains: a Resource Health record of that vault
    reporting it degraded or unavailable (or available again after that) in the gap, or a Service Health
    event naming Key Vault in the vault's region (and subscription, when both are known) whose impact
    overlaps the gap. Events reported more than HEALTH_LOOKBACK_S before the last request are too old."""
    best = unknown = None
    for c in rows:
        if c.ts > end or c.ts < last - HEALTH_LOOKBACK_S:
            continue
        if c.kind == "resource_health":
            if c.vault != vault:
                continue
            if (c.bad and c.ts >= last - 3600) or (c.recovered and c.ts > last):
                best = best or c
        elif c.bad:
            if c.end and c.end < last:
                continue
            if c.start > end:
                continue
            if sub and c.sub and c.sub != sub:
                continue
            if region and region in c.regions:
                best = best or c
            elif not region and c.regions:
                unknown = unknown or c
    return best, (None if best is not None else unknown)


def defender_row(c) -> dict:
    d = c.to_dict()
    d["sessions"] = []
    return d


def vault_context_ref(c) -> dict:
    d = {"kind": c.kind, "ts": c.ts, "title": c.title, "status": c.status, "severity": c.severity}
    if c.kind == "defender":
        d.update(alert_type=c.alert_type, ips=list(c.ips[:4]), principals=list(c.principals[:4]))
    elif c.kind == "policy":
        d.update(policy=c.policy, recovery=c.recovery)
    else:
        d.update(text=health_label(c), regions=list(c.regions))
    return d


def session_match(a, ips: set, who: set) -> str:
    """Why a session matches a Defender alert ('ip 192.0.2.7', 'principal x@y'), '' when it does not."""
    kv = getattr(a, "kv", None) or {}
    if ips:
        mine = set(getattr(a, "ip_detail", {}) or {}) | set(kv.get("ips") or {})
        hit = sorted(ips & mine)
        if hit:
            return f"ip {hit[0]}"
    if who:
        mine = {str(a.entity).lower(), str(a.display).lower(), *(str(o).lower() for o in kv.get("oids") or ())}
        if a.entity.startswith(("sp:", "kvcaller:")):
            mine.add(a.entity.split(":", 1)[1].lower())
        hit = sorted(who & mine)
        if hit:
            return f"principal {hit[0]}"
    return ""


def timeline_add(hours: dict, ts: float, cls: str, cap: int = TIMELINE_HOURS_MAX) -> int:
    """Count one request in hours ({epoch hour: Counter(class)}), keeping the newest ``cap`` hours: a new hour
    past the cap drops the oldest one. Returns how many requests that dropped (0 mostly)."""
    h = int(ts // 3600)
    dropped = 0
    if h not in hours:
        while hours and len(hours) >= cap:
            dropped += sum(hours.pop(min(hours)).values())
        hours[h] = Counter()
    hours[h][cls] += 1
    return dropped


def coverage_rows(report: dict, findings: list) -> list[dict]:
    """The catalogue's Key Vault rows (catalogue.KV_TITLES, KV_COVERAGE) for the page's coverage card, each
    with the signal kinds that cover it and how many of the run's sessions and findings carry one."""
    from .catalogue import KV_COVERAGE, KV_SIGNAL_IDS, KV_TITLES
    kinds: dict[str, list[str]] = defaultdict(list)
    for k, ids in KV_SIGNAL_IDS.items():
        for i in ids:
            kinds[i].append(k)
    hits: Counter = Counter()
    for r in report.get("results") or report.get("anomalies") or []:
        # one hit per session and catalogue row, however many of its kinds map to the row
        hits.update({i for s in r.get("signals", []) if isinstance(s, dict) and s.get("kind", "").startswith("kv_")
                     for i in KV_SIGNAL_IDS.get(s["kind"], ())})
    for f in findings:
        hits.update(set(f.get("catalogue", ())))
    return [{"id": i, "title": t, "priority": prio, "status": KV_COVERAGE[i][0], "how": KV_COVERAGE[i][1],
             "signals": sorted(kinds.get(i, [])), "hits": hits.get(i, 0)} for i, (t, prio) in KV_TITLES.items()]


@step("post", "keyvault")
def kv_step(report: dict, ctx) -> None:
    if not getattr(ctx.cfg, "kv", True):
        return
    if ctx.prog is not None and (ctx.kv or any(getattr(a, "kv", None) for a in ctx.aggs)):
        ctx.prog.step("keyvault", "Key Vault: vaults, principals, silence and probing")
    # each session with Key Vault events carries its aggregate (anomalies, and every result row)
    by_id = {a.session_id: a for a in ctx.aggs if getattr(a, "kv", None)}
    if by_id:
        for x in report.get("anomalies", []):
            a = by_id.get(x["session_id"])
            if a is not None:
                x["keyvault"] = compact(a.kv)
        for x in report.get("results", []) or []:
            a = by_id.get(x["session_id"])
            if a is not None:
                x["keyvault"] = compact(a.kv)
    block = build(report, ctx)
    if block is not None:
        report["blocks"]["keyvault"] = block
        # a Defender alert that names a session's principal or address: display context on its row
        # (no signal, no verdict, no type)
        hits = ctx.data.pop("kv_defender_sessions", None) or {}
        if hits:
            for x in (report.get("anomalies", []), report.get("results", []) or []):
                for row in x:
                    if row["session_id"] in hits:
                        row["kv_defender"] = hits[row["session_id"]]


def summary_lines(block: dict | None, n: int = 8) -> list[str]:
    """CLI summary of the block."""
    if not block:
        return []
    t = block["totals"]
    out = [f"{t['events']} Key Vault requests, {t['activity']} Activity Log changes, {t['vaults']} vaults, "
           f"{t['principals']} callers, {t['kv_sessions']} sessions ({t['anomalous_sessions']} anomalous), "
           f"{t['unauthenticated']} unauthenticated requests" + ("" if block["history"] else "; " + block["notes"][0])]
    for f in block["findings"][:n]:
        out.append(f"  [{f['kind']}] {f['text']}")
    return out
