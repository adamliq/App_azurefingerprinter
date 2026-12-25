"""Scan one IP address: every session that signed in from it, with or without a baseline.

The records are cut into sessions as for detection, and the sessions that have a sign-in from
the IP are kept whole: the rest of the session is the context of what came from the IP.

* With a baseline, the sessions are scored as ``detect`` scores them (nearest baseline
  sessions, OUTLIER, CLUSTER among themselves, each identity's own history) and triaged.
* Without one, each session is fingerprinted with no history: the signals that need none
  (spraying, credential validation, user enumeration, legacy or risky protocols, MFA fatigue,
  Conditional Access failures, hosting networks, impossible travel, risky sign-ins, ...) are
  triaged, and the novelty signals, which need a history, are left out.

Either way the scan also profiles the IP from its own sign-ins: identities, outcomes, error
codes, apps, clients, networks and locations, first and last sign-in.
"""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict

from . import cisa
from .aggregate import SessionAgg
from .analyst import atype_of, heuristic_analysis
from .baseline import ProfileStore
from .catalogue import signal_ids
from .config import HOSTING_ASNS, LEGACY_CLIENTS, Config
from .engine import State, detect
from .fingerprint import _threat_hits, fingerprint_agg
from .graph import edge_table
from .progress import Progress, silent

VERDICT_RANK = {"benign": 0, "suspicious": 1, "likely_malicious": 2}
# signals that compare with what the tenant did before: without a baseline there is nothing to compare with
NEEDS_HISTORY = {"new_identity", "rare_network", "rare_app", "dormant_identity", "external_app"}


def normalise_ip(ip: str) -> str:
    """The IP as the parser keeps it (compressed IPv6, no zone), an IPv4-mapped IPv6 address
    (::ffff:a.b.c.d) as its IPv4 address; ValueError if it is not one."""
    a = ipaddress.ip_address(str(ip).strip().split("%", 1)[0])
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return str(a)


_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128")]


def is_internal(ip: str) -> bool:
    """RFC 1918, carrier-grade NAT, loopback, link-local and unique-local addresses (not the
    documentation ranges, which Python's is_private also counts)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _INTERNAL)


def _same(a: str, ip: str) -> bool:
    if a == ip:
        return True
    try:
        return normalise_ip(a) == ip
    except ValueError:
        return False


def sessions_from(aggs: list[SessionAgg], ip: str) -> list[SessionAgg]:
    return [a for a in aggs if any(_same(e.ip, ip) for e in a.edges)]


def profile(signins, ip: str, cfg: Config, audits=()) -> dict:
    """What the IP itself did, from its own sign-ins, each counted once (attempts for account
    names that do not exist have no identity: they are counted as names tried)."""
    return profile_of([x for x in signins if _same(x.ip, ip)], ip, cfg, audits)


def profile_of(mine: list, ip: str, cfg: Config, audits=()) -> dict:
    """``profile`` from the IP's own sign-ins, already selected (ipstats.py groups every IP of a
    window in one pass and calls this per IP, so a Threat IPs row and an IP scan agree)."""
    first = min((x.ts for x in mine), default=None)
    last = max((x.ts for x in mine), default=None)
    idents: dict[str, str] = {}
    ok_ids, bad_ids, names_tried = set(), set(), set()
    apps, res, clients, errors, asns, places = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    for x in mine:
        apps[x.app or x.app_id] += 1
        res[x.resource or x.resource_id] += 1
        clients[x.client or "?"] += 1
        asns[x.asn] += 1
        loc = ", ".join(v for v in (x.city, x.country) if v)
        if loc:
            places[loc] += 1
        if x.error_code:
            errors[str(x.error_code)] += 1
        if x.kind == "probe":
            names_tried.add(x.target or x.display or x.entity)
            continue
        idents.setdefault(x.entity, x.kind)
        if x.success:
            ok_ids.add(x.entity)
        elif x.failed:
            bad_ids.add(x.entity)
    n = len(mine)
    bad = sum(1 for x in mine if x.failed)
    hosting = {**HOSTING_ASNS, **{int(a): "hosting (configured)" for a in cfg.hosting_asns}}
    top = lambda c, k=8: [[x, v] for x, v in c.most_common(k)]  # noqa: E731
    return {
        "ip": ip, "sign_ins": n, "successes": sum(1 for x in mine if x.success), "failures": bad,
        "interrupts": sum(1 for x in mine if x.interrupted), "interactive": sum(1 for x in mine if x.interactive),
        "failure_ratio": round(bad / n, 3) if n else 0.0,
        "first": first, "last": last, "identities": len(idents), "kinds": dict(Counter(idents.values())),
        "identities_succeeded": len(ok_ids), "identities_failed_only": len(bad_ids - ok_ids),
        "account_names_tried": len(names_tried),
        "apps": top(apps), "resources": top(res), "clients": top(clients), "error_codes": dict(errors.most_common(12)),
        "asns": [x for x, _ in asns.most_common() if x], "locations": top(places, 5),
        "hosting": sorted({hosting[x] for x in asns if x in hosting}),
        "threat_list": bool(cfg.threat_ips and _threat_hits({ip}, cfg.threat_ips)), "private": is_internal(ip),
        # CISA rule indicators of the IP's own sign-ins and audit events (cisa.ip_profile), or None
        "cisa": cisa.ip_profile(mine, audits, ip, _same) if getattr(cfg, "cisa", True) else None,
        # distinct values beyond the lists above (the lists are capped)
        "more": {"apps": max(0, len(apps) - 8), "resources": max(0, len(res) - 8), "clients": max(0, len(clients) - 8),
                 "error_codes": max(0, len(errors) - 12), "locations": max(0, len(places) - 5)},
    }


def findings(p: dict, cfg: Config) -> list[dict]:
    """What the IP's own sign-ins say about it (severity 0 is context, not a risk)."""
    f = []
    add = lambda sev, text: f.append({"severity": sev, "text": text})  # noqa: E731
    if p["threat_list"]:
        add(3, "On the threat-intelligence list (Config.threat_ips)")
    cf = cisa.ip_finding(p.get("cisa"))
    if cf:
        f.append(cf)
    if p["account_names_tried"]:
        n = p["account_names_tried"]
        # people mistype their names: from an address many of them use, a few unknown names are typos
        typos = n < 3 or (p["identities_succeeded"] >= 5 and n * 2 <= p["identities_succeeded"])
        add(1 if typos else 3, f"{n} account name{'s' if n > 1 else ''} that {'do' if n > 1 else 'does'} not exist in the tenant {'were' if n > 1 else 'was'} tried from it"
                                + (" (typos, or the start of enumeration)" if typos else " (user enumeration)"))
    if p["identities_failed_only"] >= 3 and p["failures"] >= p["successes"]:
        add(3, f"Failed sign-ins for {p['identities_failed_only']} identities that never succeeded from it: a password-spraying pattern")
    workload_only = p["identities"] and set(p["kinds"]) <= {"sp", "mi"}
    if p["hosting"] and workload_only:
        add(0, f"A hosting network ({', '.join(p['hosting'])}), used only by service principals and managed "
               "identities: expected for workloads in the cloud")
    elif p["hosting"]:
        add(2, f"A hosting network ({', '.join(p['hosting'])}): people rarely sign in from a data centre")
    if p["sign_ins"] >= 5 and p["failure_ratio"] >= 0.5:
        add(2, f"Most of its sign-ins failed ({p['failure_ratio']:.0%} of {p['sign_ins']})")
    legacy = [c for c, _ in p["clients"] if c in LEGACY_CLIENTS]
    if legacy:
        add(2, f"Legacy authentication clients: {', '.join(legacy)}")
    if p["identities_succeeded"] >= 5 and p["failure_ratio"] < 0.2:
        add(0, f"{p['identities_succeeded']} identities signed in successfully from it: probably an office, VPN or proxy address")
    if p["private"]:
        add(0, "A private address: inside your network, or the address a proxy or gateway reports")
    if not p["sign_ins"]:
        add(0, "No sign-in from this IP in the range searched")
    return f


def verdict_of(found: list[dict]) -> tuple[str, int]:
    """The IP's own verdict and risk (0-10) from its findings: the sum of their weights (a finding's
    ``weight``, else its display severity: a strong CISA hit shows as 3, high, and weighs 4)."""
    score = max(0, min(10, sum(f.get("weight", f["severity"]) for f in found)))
    return ("likely_malicious" if score >= 7 else "suspicious" if score >= 3 else "benign"), score


def _signals(fp) -> list[dict]:
    return [{"pillar": s.pillar, "kind": s.kind, "severity": s.severity, "text": s.text,
             "catalogue": list(signal_ids(s.kind, fp.kind, s.refs))} for s in fp.signals]


def _ip_part(a: SessionAgg, ip: str) -> dict:
    mine = [e for e in a.edges if _same(e.ip, ip)]
    return {"sign_ins": sum(e.events for e in mine), "succeeded": sum(e.successes for e in mine),
            "failed": sum(e.failures for e in mine),
            "errors": dict(sum((Counter(e.errors) for e in mine), Counter())),
            "first": min((e.first for e in mine), default=a.start), "last": max((e.last for e in mine), default=a.end)}


def _pattern_matcher(cfg: Config):
    """The known-pattern library for the scan's own sessions (as patternrun.score_report: a broken
    override file falls back to the built-in library)."""
    from .patterns import Matcher, load_library
    try:
        defs = load_library(cfg)
    except (OSError, ValueError):
        defs = load_library(None)
    return Matcher(defs, getattr(cfg, "pattern_min_score", 0.5), getattr(cfg, "pattern_top_k", 3))


def _pattern_matches(matcher, a: SessionAgg, cfg: Config, profile, signals, audit: bool, cluster=None) -> list:
    from .patterns import build_view
    view = build_view(a, cfg, profile, signals or (), audit,
                      {"cluster_identities": len((cluster or {}).get("identities") or ())})
    return [m.to_dict() for m in matcher.match(view)]


def scan(aggs: list[SessionAgg], signins: list, ip: str, state: State | None = None, cfg: Config | None = None,
         prog: Progress | None = None, audits=()) -> dict:
    """The IP's profile and its sessions, each triaged; with ``state`` also scored against that
    baseline, and ``report`` is detect's report on them (for the page's run view)."""
    prog = silent(prog)
    ip = normalise_ip(ip)
    cfg = state.cfg if state is not None else (cfg or Config())
    prog.step("select", f"Keeping the sessions with a sign-in from {ip}", len(aggs))
    sel = sessions_from(aggs, ip)
    prog.note(ip_sessions=len(sel))
    mine = [x for x in signins if _same(x.ip, ip)]
    out = {"ip": ip, "compare": state is not None, "sessions_scanned": len(aggs),
           "profile": profile_of(mine, ip, cfg, audits), "sessions": []}
    report = None
    # every session from the IP is scored against the known-pattern library before the analyst
    # triages it, so its verdict and reasons can name the pattern (as enrich's PRE step does for runs)
    matcher = _pattern_matcher(cfg)
    audit = any(a.audits or a.changed_before for a in sel)
    if state is not None:
        report = detect(sel, state, detail=True, prog=prog)
        by_id = {r["session_id"]: r for r in report.get("results", [])}
        anom = {a["session_id"]: a for a in report["anomalies"]}
        prog.step("triage", f"Triaging {len(sel):,} sessions (heuristic analyst)", len(sel))
        for i, a in enumerate(sel):
            r = by_id[a.session_id]
            full = anom.get(a.session_id)
            # the analyst triages every session from the IP, not only the anomalous ones
            item = {**r, "features": (full or {}).get("features"), "cluster": (full or {}).get("cluster"),
                    "privileged": (full or {}).get("privileged")}
            cv = cisa.view(a.cisa) if getattr(cfg, "cisa", True) else None
            if cv:
                item["cisa"] = cv
            atype = atype_of(r["types"])
            item.pop("vector", None)
            item.pop("neighbours", None)
            item["patterns"] = _pattern_matches(matcher, a, cfg, state.profiles.get(a.entity), r["signals"], audit,
                                                item.get("cluster"))
            out["sessions"].append({**_row(a, ip), "types": r["types"], "nn_score": r["nn_score"],
                                    "own_history_score": r["own_history_score"], "cluster": item.get("cluster"),
                                    "signals": r["signals"], "fingerprint": r["fingerprint"],
                                    "patterns": item["patterns"], "cisa": item.get("cisa"),
                                    "analysis": heuristic_analysis(item, atype)})
            prog.tick(i + 1)
    else:
        empty = ProfileStore()
        prog.step("fingerprint", "Fingerprinting each session without a baseline (no history)", len(sel))
        for i, a in enumerate(sel):
            fp = fingerprint_agg(a, empty, cfg)
            fp.signals = [s for s in fp.signals if s.kind not in NEEDS_HISTORY]
            item = {"session_id": fp.session_id, "entity": fp.entity, "display": fp.display, "kind": fp.kind,
                    "types": [], "nn_score": None, "signals": _signals(fp), "features": fp.features,
                    "privileged": fp.entity in {x.lower() for x in cfg.privileged} or fp.display in cfg.privileged}
            cv = cisa.view(a.cisa) if getattr(cfg, "cisa", True) else None
            if cv:
                item["cisa"] = cv
            item["patterns"] = _pattern_matches(matcher, a, cfg, None, item["signals"], audit)
            out["sessions"].append({**_row(a, ip), "types": [], "nn_score": None, "own_history_score": None,
                                    "cluster": None, "signals": item["signals"], "fingerprint": fp.text,
                                    "patterns": item["patterns"], "cisa": item.get("cisa"),
                                    "analysis": heuristic_analysis(item, "IP")})
            prog.tick(i + 1)
    out["sessions"].sort(key=lambda s: (-s["analysis"]["risk_score"], s["start"]))
    worst = max((s["analysis"] for s in out["sessions"]), default=None,
                key=lambda x: (VERDICT_RANK[x["verdict"]], x["risk_score"]))
    kinds = Counter(s["kind"] for s in out["sessions"]).most_common()
    signal_count: dict[str, int] = defaultdict(int)
    for s in out["sessions"]:
        for k in {x["kind"] for x in s["signals"]}:
            signal_count[k] += 1
    # the IP is judged on what came from it; a session's verdict can come from its other IPs
    out["findings"] = findings(out["profile"], cfg)
    out["verdict"], out["risk_score"] = verdict_of(out["findings"])
    out["worst_session"] = ({"verdict": worst["verdict"], "risk_score": worst["risk_score"]} if worst else None)
    out["session_verdicts"] = dict(Counter(s["analysis"]["verdict"] for s in out["sessions"]))
    out["session_kinds"] = dict(kinds)
    out["signal_sessions"] = dict(sorted(signal_count.items(), key=lambda kv: -kv[1]))
    out["anomalies"] = sum(1 for s in out["sessions"] if s["types"])
    if state is not None:
        out["thresholds"] = {"outlier": cfg.outlier_threshold, "cluster": cfg.cluster_threshold}
    # the IP's time lapse, as a Threat IPs row has it (ipstats.ip_timeline): a session is anomalous
    # when detect flagged it (with a baseline) and carries its triage risk either way
    from .ipstats import TL_COLS, ip_timeline
    out["timeline"] = ip_timeline(sorted(mine, key=lambda x: x.ts), [
        (s["from_ip"]["first"], s["from_ip"]["last"], bool(s["types"]), s["analysis"]["risk_score"])
        for s in out["sessions"]])
    out["timeline_cols"] = list(TL_COLS)
    return {"scan": out, "report": report, "aggs": sel}


def _row(a: SessionAgg, ip: str) -> dict:
    return {"session_id": a.session_id, "entity": a.entity, "display": a.display, "kind": a.kind,
            "start": a.start, "end": a.end, "session_sign_ins": a.events, "from_ip": _ip_part(a, ip),
            "edges": edge_table(a, limit=25)}
