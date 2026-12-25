"""Splunk Enterprise Security context: the engine's half (DESIGN.md, "Splunk ES context").

The page looks up, for the IPs and identities of a run, what Enterprise Security already knows
about them: notables that mention them, the risk index, ``threat_activity`` and the ``ip_intel``
threat-intelligence lookup. The searches run in the browser, as the Splunk user
(``splunk/ui/src/app/escontext.js``). This module is what the engine needs for it:

* ``scope(...)``: which IPs and identities a run looks up, deterministic and bounded (the
  anomalous ones first, then by risk and sessions), with a counter for what was left out. The
  POST step ``escontext`` puts it in ``report["blocks"]["escontext"]`` (the page's
  ``run.x.escontext``).
* The run-scoped threat-intelligence feed. Only ``ip_intel`` may change a verdict, and only for
  one detect run: ``entraprintdetect threat_ips="a,b,c/24"`` and ``entraprintstate
  action=detect threat_ips=...`` add the entries to ``cfg.threat_ips`` for that run (the
  ``threat_intel_ip`` signal, SIN-010). ``parse_feed`` validates them (canonical, global, IPv4
  at least /16, IPv6 at least /32, at most ``FEED_MAX``); a feed is never written into a
  baseline: a learning run with a feed is refused. The step records the feed (entries, sha256,
  which IPs it hit) and marks each session it hit (``es_ti``).

Notables, risk and threat_activity are display only: nothing here reads them.
"""
from __future__ import annotations

import hashlib
import ipaddress

from . import enrich
from .target import ip_value

VERSION = 1
FEED_MAX = 1000             # entries a run-scoped feed may hold (the option is refused above it)
FEED_MIN_PREFIX = {4: 16, 6: 32}
SCOPE_MAX_IPS = 500
SCOPE_MAX_USERS = 250
SESSION_HITS_MAX = 20       # es_ti entries kept per session (es_ti_more counts the rest)

# Not looked up and never fed: private, carrier-grade NAT, loopback, link-local, unique-local,
# unspecified, multicast and reserved. The same table is in escontext.js (NON_GLOBAL). The
# documentation ranges are allowed, as in ipscan.is_internal: the synthetic tenant uses them.
NON_GLOBAL = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def is_global(net) -> bool:
    """An address or network outside NON_GLOBAL (a network must not overlap it)."""
    if isinstance(net, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return not any(net.version == n.version and net in n for n in NON_GLOBAL)
    return not any(net.version == n.version and net.overlaps(n) for n in NON_GLOBAL)


def canonical_ip(s) -> str | None:
    """The canonical text of an IPv4 or IPv6 address (an IPv4-mapped IPv6 address as its IPv4
    address: ES notables and ip_intel hold the IPv4 text), or None."""
    try:
        return str(ip_value(s))
    except ValueError:
        return None


def feed_entry(s: str) -> str:
    """One feed entry, canonical: an address, or a network whose host bits are zero. ValueError
    (with the reason) for anything else, for a non-global entry, or a range wider than /16 (IPv4)
    or /32 (IPv6)."""
    t = str(s).strip()
    if not t:
        raise ValueError("empty entry")
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=True)
            if net.prefixlen < FEED_MIN_PREFIX[net.version]:
                raise ValueError(f"{t}: wider than /{FEED_MIN_PREFIX[net.version]}")
            if net.num_addresses == 1:
                net = net.network_address
        else:
            net = ipaddress.ip_address(t)
    except ValueError as e:
        if "wider than" in str(e):
            raise
        raise ValueError(f"{t[:64]!r}: not an IP address or CIDR") from None
    if not is_global(net):
        raise ValueError(f"{t}: not a global address")
    return str(net)


def parse_feed(text) -> list[str]:
    """``threat_ips="a,b,c/24"`` -> canonical entries, sorted, without duplicates. Raises
    ValueError on a bad entry or on more than FEED_MAX entries: a feed is never cut silently."""
    if text is None:
        return []
    parts = [p for p in str(text).replace(";", ",").replace(" ", ",").split(",") if p.strip()]
    if len(parts) > FEED_MAX:
        raise ValueError(f"threat_ips has {len(parts)} entries: at most {FEED_MAX} per run")
    return sorted({feed_entry(p) for p in parts}, key=_entry_key)


def _entry_key(e: str):
    n = ipaddress.ip_network(e, strict=False)
    return (n.version, int(n.network_address), n.prefixlen)


def run_threat_ips(static: list[str], feed: list[str]) -> list[str]:
    """The run's list: the baseline's static cfg.threat_ips first, then the feed's new entries."""
    seen = set(static)
    return list(static) + [e for e in feed if e not in seen]


def feed_sha256(feed: list[str]) -> str:
    return hashlib.sha256("\n".join(feed).encode()).hexdigest()


def _hits(ips, feed: list[str]) -> list[str]:
    nets = [ipaddress.ip_network(e, strict=False) for e in feed]
    out = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(a.version == n.version and a in n for n in nets):
            out.append(ip)
    return sorted(out)


def _is_user(entity: str, kind: str) -> bool:
    return kind == "user" and "@" in entity and not entity.startswith(("probe:", "sp:", "source:"))


def scope(rows: list[dict], ips_of: dict[str, list[str]], max_ips: int = SCOPE_MAX_IPS,
          max_users: int = SCOPE_MAX_USERS) -> dict:
    """The IPs and user identities a run looks up in ES. ``rows``: one per session with
    session_id, entity, kind, types and risk (0-10); ``ips_of``: session_id -> its IPs.
    Ordered by (anomalous first, highest risk, most sessions, value) and capped, with counters."""
    ip_rank: dict[str, list] = {}
    user_rank: dict[str, list] = {}
    for r in rows:
        anom = 1 if r.get("types") else 0
        risk = r.get("risk") or 0
        for ip in ips_of.get(r["session_id"], ()):
            c = canonical_ip(ip)
            if c is None or not is_global(ipaddress.ip_address(c)):
                continue
            x = ip_rank.setdefault(c, [0, 0, 0])
            x[0], x[1], x[2] = max(x[0], anom), max(x[1], risk), x[2] + 1
        if _is_user(r["entity"], r.get("kind", "")):
            x = user_rank.setdefault(r["entity"], [0, 0, 0])
            x[0], x[1], x[2] = max(x[0], anom), max(x[1], risk), x[2] + 1

    def order(d):
        return sorted(d, key=lambda k: (-d[k][0], -d[k][1], -d[k][2], k))
    ips, users = order(ip_rank), order(user_rank)
    return {
        "ips": ips[:max_ips], "users": users[:max_users],
        "ips_total": len(ips), "users_total": len(users),
        "ips_cut": max(0, len(ips) - max_ips), "users_cut": max(0, len(users) - max_users),
        "anomalous_ips": sum(1 for k in ips if ip_rank[k][0]),
        "anomalous_users": sum(1 for k in users if user_rank[k][0]),
        "max_ips": max_ips, "max_users": max_users,
    }


@enrich.step("post", "escontext")
def _step(report: dict, ctx: enrich.Context) -> None:
    """report.blocks.escontext: the lookup scope and the run-scoped feed; es_ti per session."""
    ips_of = {a.session_id: [e.ip for e in a.edges] for a in ctx.aggs}
    risk_of = {a["session_id"]: a.get("analysis", {}).get("risk_score", 0) for a in report.get("anomalies", [])}
    types_of = {a["session_id"]: a["types"] for a in report.get("anomalies", [])}
    rows = [{"session_id": a.session_id, "entity": a.entity, "kind": a.kind,
             "types": types_of.get(a.session_id, []), "risk": risk_of.get(a.session_id, 0)} for a in ctx.aggs]
    feed = list(ctx.data.get("ti_feed") or [])
    block = {"version": VERSION, "scope": scope(rows, ips_of),
             "feed": {"entries": len(feed), "sha256": feed_sha256(feed) if feed else None,
                      "static_entries": ctx.data.get("ti_static", len(ctx.cfg.threat_ips)),
                      "hit_ips": [], "hit_ips_cut": 0, "hit_sessions": 0}}
    if feed:
        all_ips = sorted({ip for v in ips_of.values() for ip in v})
        hit = set(_hits(all_ips, feed))
        block["feed"]["hit_ips"] = sorted(hit)[:SCOPE_MAX_IPS]
        block["feed"]["hit_ips_cut"] = max(0, len(hit) - SCOPE_MAX_IPS)
        per = {sid: sorted(set(v) & hit) for sid, v in ips_of.items()}
        per = {k: v for k, v in per.items() if v}
        block["feed"]["hit_sessions"] = len(per)
        for coll in (report.get("results") or [], report.get("anomalies") or []):
            for r in coll:
                h = per.get(r["session_id"])
                if h:
                    r["es_ti"] = h[:SESSION_HITS_MAX]
                    if len(h) > SESSION_HITS_MAX:
                        r["es_ti_more"] = len(h) - SESSION_HITS_MAX
    report["blocks"]["escontext"] = block
