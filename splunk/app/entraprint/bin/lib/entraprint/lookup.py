"""What the page's header search box looks through: a small index on each session of the run.

The search box (``splunk/ui/src/app/lookup.js``) answers from the run that is open in the page
and computes nothing new. Most of what it matches is already on a session's row (identity,
display name, session id, the top 25 sign-in edges), but a session can have more edges than
that. This POST step adds ``lookup`` to each entry of ``report["results"]``:

    {"ips": [...], "ips_more": n,           # every distinct IP of the session (normalised text)
     "apps": [...], "apps_more": n,         # application names
     "app_ids": [...], "app_ids_more": n,   # application (client) ids, the service principal's own included
     "object_ids": [...]}                   # users: the object id (userId) of the identity

and ``report["blocks"]["lookup"]``: ``{"version", "sessions", "ips", "capped_sessions", "caps"}``.
Every list is capped (``CAPS``) and the rest counted, never dropped silently.
"""
from __future__ import annotations

from collections import defaultdict

from .enrich import step
from .target import ip_value

VERSION = 1
# ips: a spray session can use hundreds of addresses, and a capped one could fall out of a
# search, so the cap is high (short strings); the page still flags any session over a cap.
CAPS = {"ips": 1024, "apps": 32, "app_ids": 32, "object_ids": 4}


def norm_ip(ip: str) -> str:
    """The address as ipscan keeps it (compressed IPv6, lower case, no zone, an IPv4-mapped IPv6
    address as its IPv4 address), so the search finds what Threat IPs and the scans show."""
    try:
        return str(ip_value(ip))
    except ValueError:
        return str(ip)


def _text(x) -> str:
    """A value as the search index keeps it: text (a malformed record can carry a number, a list
    or an object where Entra writes a string)."""
    return x if isinstance(x, str) else "" if x is None else str(x)


def _capped(values, cap: int) -> tuple[list, int]:
    v = sorted({_text(x) for x in values} - {""})
    return v[:cap], max(0, len(v) - cap)


def session_lookup(agg, object_ids=()) -> dict:
    """The ``lookup`` entry of one SessionAgg."""
    out: dict = {}
    for key, vals in (("ips", [norm_ip(_text(e.ip)) for e in agg.edges if e.ip]),
                      ("apps", [e.app for e in agg.edges]),
                      ("app_ids", [e.app_id for e in agg.edges])):
        out[key], out[f"{key}_more"] = _capped(vals, CAPS[key])
    out["object_ids"] = sorted({_text(x) for x in object_ids} - {""})[:CAPS["object_ids"]]
    return out


@step("post", "lookup")
def lookup_step(report: dict, ctx) -> None:
    results = report.get("results")
    if not results:
        return
    aggs = {a.session_id: a for a in ctx.aggs}
    ids: dict[str, set] = defaultdict(set)
    for s in ctx.signins:
        uid = _text(getattr(s, "user_id", ""))  # absent on records collected before the field existed
        if uid:
            ids[s.entity].add(uid)
    capped = 0
    all_ips: set = set()
    for r in results:
        a = aggs.get(r["session_id"])
        if a is None:
            continue
        lk = session_lookup(a, ids.get(r["entity"], ()))
        r["lookup"] = lk
        all_ips.update(lk["ips"])
        capped += bool(lk["ips_more"] or lk["apps_more"] or lk["app_ids_more"])
    report["blocks"]["lookup"] = {"version": VERSION, "sessions": sum(1 for r in results if "lookup" in r),
                                  "ips": len(all_ips), "capped_sessions": capped, "caps": dict(CAPS)}
