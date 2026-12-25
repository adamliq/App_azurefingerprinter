"""The CISA indicator step of the report (enrich.py; DESIGN.md, "CISA ARTEX indicators").

A PRE step, so the analyst reads what it adds:

* per session: ``report["results"][i]["cisa"]`` and ``report["anomalies"][i]["cisa"]`` (the
  session view of cisa.view: ids, categories with their record counts, strength, address role,
  clause, sign-ins and audit events with hits), only for sessions with hits;
* ``report["blocks"]["cisa"]``, the page's ``run.x.cisa``::

    {"enabled": bool,                      # Config.cisa
     "table": {tag, prefix, digest, rule{id, title, incident, tlp, author, date, modified, level,
               status}, provenance{sha256, source_url, retrieved, licence, ...}, url,
               indicators, by_category, by_mode, shared_egress, sources, coverage,
               not_observable},
     "hits": {"records", "signins", "audits", "sessions", "anomalies",
              "by_strength": {"strong", "medium", "weak"} (sessions),
              "by_category": {cat: {"records", "sessions"}},
              "ips", "ips_listed", "identities"},
     "indicators": [{id, list, category, confidence, mode, value, shared_egress, records,
                     sessions, ips}],  "indicators_more": n,     # hit ids only, <= 200
     "sessions": [{session_id, entity, display, strength, ip, categories, ids, types}],
     "sessions_more": n,                                         # strongest first, <= 50
     "ips": [{ip, records, strength, listed, ids}], "ips_more": n,
     "identities": [{entity, display, sessions, strength}], "identities_more": n}

Records are counted from the parsed sign-ins and audit events the path has (the context's
signins / audits); in an IP scan (``ctx.mode == "ipscan"``) only the records from the scanned
address (``ctx.target["ip"]``, or any of ``ctx.target["cidrs"]`` in a scan of several) count, since the context holds the whole window. A path without
records (the CLI's detect on aggregates) counts from the sessions. Indicator values in the block are the rule's public indicators, for hit ids only;
the matched log text is never kept.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from . import cisa
from .enrich import step

_RANK = cisa.RANK


def _cap(items: list, n: int) -> tuple[list, int]:
    return items[:n], max(0, len(items) - n)


def table_info(cfg) -> dict:
    """The table's provenance and counts, and whether matching is on (Settings, state info)."""
    return {"enabled": bool(getattr(cfg, "cisa", True)), "table": cisa.default().meta()}


def block(report: dict, ctx) -> dict:
    m = cisa.default()
    out = table_info(ctx.cfg)
    if not out["enabled"]:
        out.update({"hits": None, "indicators": [], "sessions": [], "ips": [], "identities": []})
        return out
    views: dict[str, dict] = {}
    for a in ctx.aggs:
        v = cisa.view(a.cisa, m)
        if v:
            views[a.session_id] = (a, v)
    types = {x["session_id"]: x["types"] for x in report.get("anomalies", [])}

    # records: from the parsed records when the path has them, else from the sessions
    ind_records: Counter = Counter()
    ind_ips: dict[str, set] = defaultdict(set)
    ip_rec: Counter = Counter()
    ip_ids: dict[str, set] = defaultdict(set)
    rec_signins = rec_audits = 0
    cat_records: Counter = Counter()
    # an IP scan's context holds every record of the window: count only the scanned IP's records
    # (several addresses and ranges: ``ctx.target["cidrs"]``, any of them)
    t = (ctx.target or {}) if ctx.mode == "ipscan" else {}
    target = t.get("ip")
    if target:
        from .ipscan import _same
        if t.get("cidrs"):
            from .target import Target
            _tgt = Target.parse(list(t["cidrs"]))
            if not _tgt.single:
                _same = lambda a, _ip: _tgt.contains(a)  # noqa: E731
            else:
                target = _tgt.single
    if ctx.signins or ctx.audits:
        for kind, xs in (("signin", ctx.signins), ("audit", ctx.audits)):
            for x in xs:
                c = getattr(x, "cisa", "")
                if not c:
                    continue
                if target and not (x.ip and _same(x.ip, target)):
                    continue
                if kind == "signin":
                    rec_signins += 1
                else:
                    rec_audits += 1
                cats = set()
                for i in c.split(";"):
                    b = cisa.base_id(i)
                    if b not in m.ind:
                        continue
                    ind_records[b] += 1
                    cats.add(m.ind[b]["category"])
                    if x.ip:
                        ind_ips[b].add(x.ip)
                        ip_ids[x.ip].add(i)
                for cat in cats:
                    cat_records[cat] += 1
                if x.ip:
                    ip_rec[x.ip] += 1
    else:
        for a, v in views.values():
            rec_signins += v["signins"]
            rec_audits += v["audits"]
            for i, n in a.cisa["ids"].items():
                b = cisa.base_id(i)
                if b in m.ind:
                    ind_records[b] += n
            for cat, n in v["categories"].items():
                cat_records[cat] += n
            for ip, n in (a.cisa.get("ips") or {}).items():
                ip_rec[ip] += n
                ip_ids[ip].update(v["ids"])
                for i in v["ids"]:
                    ind_ips[cisa.base_id(i)].add(ip)

    ind_sessions: Counter = Counter()
    cat_sessions: Counter = Counter()
    by_strength: Counter = Counter()
    idents: dict[str, dict] = {}
    for a, v in views.values():
        by_strength[v["strength"]] += 1
        for i in {cisa.base_id(x) for x in a.cisa["ids"]}:
            ind_sessions[i] += 1
        for cat in v["categories"]:
            cat_sessions[cat] += 1
        e = idents.setdefault(a.entity, {"entity": a.entity, "display": a.display, "sessions": 0, "strength": "weak"})
        e["sessions"] += 1
        if _RANK[v["strength"]] > _RANK[e["strength"]]:
            e["strength"] = v["strength"]

    indicators = []
    for i in sorted(ind_records, key=cisa.idnum):
        d = m.describe(i)
        d.update({"records": ind_records[i], "sessions": ind_sessions.get(i, 0), "ips": len(ind_ips.get(i, ()))})
        indicators.append(d)
    indicators, ind_more = _cap(indicators, cisa.INDICATORS_MAX)

    sess = sorted(views.values(), key=lambda av: (-_RANK[av[1]["strength"]], av[0].start, av[0].session_id))
    sessions = [{"session_id": a.session_id, "entity": a.entity, "display": a.display, "start": a.start,
                 "strength": v["strength"], "ip": v["ip"], "categories": v["categories"], "ids": v["ids"][:8],
                 "types": types.get(a.session_id, [])} for a, v in sess]
    sessions, sess_more = _cap(sessions, cisa.LIST_MAX)

    ips = []
    for ip in sorted(ip_rec, key=lambda k: (-ip_rec[k], k)):
        ids = cisa.merge(ip_ids[ip])
        inf = m.info(ids) if ids else None
        ips.append({"ip": ip, "records": ip_rec[ip], "strength": inf.strength if inf else "",
                    "listed": any(x.endswith("@a") for x in ip_ids[ip]),
                    "ids": sorted(ip_ids[ip], key=cisa.idnum)[:cisa.IP_IDS]})
    n_ips = len(ips)
    n_listed = sum(1 for x in ips if x["listed"])
    ips, ips_more = _cap(ips, cisa.LIST_MAX)

    ident = sorted(idents.values(), key=lambda e: (-_RANK[e["strength"]], -e["sessions"], e["entity"]))
    n_idents = len(ident)
    ident, ident_more = _cap(ident, cisa.LIST_MAX)

    out.update({
        "hits": {"records": rec_signins + rec_audits, "signins": rec_signins, "audits": rec_audits,
                 "sessions": len(views), "anomalies": sum(1 for sid in views if types.get(sid)),
                 "by_strength": {s: by_strength.get(s, 0) for s in cisa.STRENGTHS},
                 "by_category": {c: {"records": cat_records[c], "sessions": cat_sessions.get(c, 0)}
                                 for c in sorted(set(cat_records) | set(cat_sessions))},
                 "ips": n_ips, "ips_listed": n_listed, "identities": n_idents},
        "indicators": indicators, "indicators_more": ind_more,
        "sessions": sessions, "sessions_more": sess_more,
        "ips": ips, "ips_more": ips_more,
        "identities": ident, "identities_more": ident_more,
    })
    return out


@step("pre", "cisa")
def cisa_step(report: dict, ctx) -> None:
    """Per-session CISA views (before the analyst reads them) and the report block."""
    if getattr(ctx.cfg, "cisa", True):
        m = cisa.default()
        views = {a.session_id: v for a in ctx.aggs for v in (cisa.view(a.cisa, m),) if v}
        for key in ("results", "anomalies"):
            for r in report.get(key, ()):
                v = views.get(r["session_id"])
                if v:
                    r["cisa"] = v
    report["blocks"]["cisa"] = block(report, ctx)
