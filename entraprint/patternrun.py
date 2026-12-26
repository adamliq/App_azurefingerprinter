"""The known-pattern library as a report step (enrich.py): every session scored, top matches per
session, and the report block "patterns" (DESIGN.md, "Known-pattern library").

It runs as a PRE step, before the analyst, so the heuristic analyst can name the session's top
attack pattern and its ATT&CK techniques.

Per session (``report["results"][i]["patterns"]`` and ``report["anomalies"][i]["patterns"]``):
at most ``Config.pattern_top_k`` matches, each ``PatternMatch.to_dict()``.

Report block ``report["blocks"]["patterns"]`` (the page's ``run.x.patterns``)::

    {"version": "<12 hex>", "builtin_version": "<12 hex>", "source": "<pattern file>" | null,
     "library": 28, "custom": 0,      # patterns added or changed by the file
     "min_score": 0.5, "top_k": 3,
     "scope": "sessions" | "anomalies",   # what was scored: every session (detail reports) or
                                          # only the anomalies (a report without "results")
     "scored": 127, "matched": 98,        # sessions scored / with at least one match
     "audit": true,                       # AuditLogs were in the run (audit predicates observable)
     "patterns": [{**PatternDef.to_dict(), "sessions": n, "identities": n, "anomalies": n,
                   "top": n (sessions where it is the best match), "best_score": x,
                   "matches": [{"session_id", "entity", "display", "kind", "score", "confidence",
                                "anomaly": bool, "types": ["OUTLIER", ...]}, ...],  # at most MAX_MATCHES, best first
                   "matches_more": n}, ...],                    # the ones left out
     "error": "..."}                      # only if the override file could not be read

The block lists every pattern of the library, matched or not, in library order.
"""
from __future__ import annotations

from .enrich import Context, step
from .patterns import LIBRARY, LIBRARY_VERSION, Matcher, build_view, kv_profile, load_library, st_profile

MAX_MATCHES = 100   # sessions listed per pattern in the block (the rest are counted)


def _profile(ctx: Context, entity: str):
    st = ctx.state
    return st.profiles.get(entity) if st is not None and getattr(st, "profiles", None) is not None else None


def score_report(report: dict, ctx: Context) -> dict:
    """Score the report's sessions; returns the block (and sets the per-session keys)."""
    cfg = ctx.cfg
    err = None
    try:
        defs = load_library(cfg)
    except (OSError, ValueError) as e:  # a broken override file must not lose the run
        err = f"pattern file {cfg.pattern_file!r} not used: {e}"
        defs = load_library(None)
    m = Matcher(defs, getattr(cfg, "pattern_min_score", 0.5), getattr(cfg, "pattern_top_k", 3))
    aggs = {a.session_id: a for a in ctx.aggs}
    audit = bool(ctx.audits) or any(a.audits or a.changed_before for a in ctx.aggs)
    anomalies = {a["session_id"]: a for a in report.get("anomalies", [])}
    results = report.get("results")
    rows = results if results is not None else list(anomalies.values())
    stats = {d.id: {"sessions": 0, "identities": set(), "anomalies": 0, "top": 0, "best_score": 0.0, "matches": []}
             for d in defs}
    matched = scored = 0
    for r in rows:
        agg = aggs.get(r["session_id"])
        if agg is None:
            continue
        scored += 1
        an = anomalies.get(r["session_id"])
        c = (an or {}).get("cluster") or {}
        view = build_view(agg, cfg, _profile(ctx, agg.entity), r.get("signals") or (), audit,
                          {"cluster_identities": len(c.get("identities") or ())},
                          kv_profile(ctx.state, agg.entity) if getattr(agg, "kv", None) else None,
                          st_profile(ctx.state, agg.entity) if getattr(agg, "st", None) else None)
        ms = [x.to_dict() for x in m.match(view)]
        r["patterns"] = ms
        if an is not None and an is not r:
            an["patterns"] = ms
        if ms:
            matched += 1
        for j, x in enumerate(ms):
            s = stats[x["id"]]
            s["sessions"] += 1
            s["identities"].add(agg.entity)
            s["anomalies"] += an is not None
            s["top"] += j == 0
            s["best_score"] = max(s["best_score"], x["score"])
            s["matches"].append({"session_id": agg.session_id, "entity": agg.entity, "display": agg.display,
                                 "kind": agg.kind, "start": agg.start, "score": x["score"],
                                 "confidence": x["confidence"], "anomaly": an is not None,
                                 "types": list((an or {}).get("types") or ())})
    out = []
    for d in defs:
        s = stats[d.id]
        lst = sorted(s["matches"], key=lambda t: (-t["score"], not t["anomaly"], t["start"], t["session_id"]))
        out.append({**d.to_dict(), "sessions": s["sessions"], "identities": len(s["identities"]),
                    "anomalies": s["anomalies"], "top": s["top"], "best_score": s["best_score"],
                    "matches": lst[:MAX_MATCHES], "matches_more": max(0, len(lst) - MAX_MATCHES)})
    builtin = set(LIBRARY)
    block = {"version": m.version, "builtin_version": LIBRARY_VERSION,
             "source": (cfg.pattern_file or None) if err is None else None,
             "library": len(defs), "custom": sum(1 for d in defs if d not in builtin),
             "min_score": m.min_score, "top_k": m.top_k,
             "scope": "sessions" if results is not None else "anomalies",
             "scored": scored, "matched": matched, "audit": audit, "patterns": out}
    if err:
        block["error"] = err
    return block


@step("pre", "patterns")
def patterns_step(report: dict, ctx: Context) -> None:
    report.setdefault("blocks", {})["patterns"] = score_report(report, ctx)
