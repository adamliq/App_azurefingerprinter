"""Graph view of sessions.

    (:Identity)-[:STARTED]->(:Session)-[:SIGNED_IN {app, client, events, failures}]->(:Resource)
    (:Session)-[:FROM {events, failures}]->(:IP {asn, country})

In PLoB the graph (Neo4j) is the source of truth that analysts and the AI
pull context from. Here we build the same shape in memory, use it to give the
analyst a compact edge table, and can export it as Cypher for Neo4j.
"""
from __future__ import annotations

import json
from collections import defaultdict

from .aggregate import SessionAgg


def edge_table(agg: SessionAgg, limit: int = 40) -> list[dict]:
    """The most informative edges for an analyst: failures first, then by volume."""
    edges = sorted(agg.edges, key=lambda e: (-(e.failures > 0), -e.interactive, -e.events, e.first))
    out = [{
        "ip": e.ip, "asn": e.asn, "location": ", ".join(x for x in (e.city, e.country) if x),
        "app": e.app, "resource": e.resource, "client": e.client, "sign_ins": e.events,
        "succeeded": e.successes, "failed": e.failures, "interactive": e.interactive,
        "errors": e.errors, "offset_s": round(e.first - agg.start, 1),
    } for e in edges[:limit]]
    if len(edges) > limit:
        out.append({"note": f"{len(edges) - limit} more edges omitted"})
    return out


def to_cypher(aggs: list[SessionAgg], extra: dict[str, dict] | None = None) -> str:
    """Neo4j import script. `extra` maps session_id -> properties (e.g. anomaly info)."""
    q = json.dumps
    lines = ["CREATE CONSTRAINT identity_id IF NOT EXISTS FOR (i:Identity) REQUIRE i.id IS UNIQUE;",
             "CREATE CONSTRAINT session_id IF NOT EXISTS FOR (s:Session) REQUIRE s.id IS UNIQUE;",
             "CREATE CONSTRAINT resource_id IF NOT EXISTS FOR (r:Resource) REQUIRE r.id IS UNIQUE;",
             "CREATE CONSTRAINT ip_addr IF NOT EXISTS FOR (p:IP) REQUIRE p.addr IS UNIQUE;"]
    for s in aggs:
        props = {"start": s.start, "end": s.end, "sign_ins": s.events, **(extra or {}).get(s.session_id, {})}
        prop_txt = ", ".join(f"s.{k} = {q(v)}" for k, v in props.items())
        lines.append(f"MERGE (i:Identity {{id: {q(s.entity)}}}) SET i.name = {q(s.display)}, i.kind = {q(s.kind)} "
                     f"MERGE (s:Session {{id: {q(s.session_id)}}}) SET {prop_txt} "
                     f"MERGE (i)-[:STARTED]->(s);")
        by_ip: dict[str, list] = defaultdict(lambda: [0, 0, None])
        for e in s.edges:
            lines.append(
                f"MATCH (s:Session {{id: {q(s.session_id)}}}) "
                f"MERGE (r:Resource {{id: {q(e.resource_id)}}}) SET r.name = {q(e.resource)} "
                f"MERGE (s)-[c:SIGNED_IN {{app: {q(e.app)}, client: {q(e.client)}, ip: {q(e.ip)}}}]->(r) "
                f"SET c.events = {e.events}, c.failures = {e.failures}, c.first = {e.first}, c.last = {e.last};")
            b = by_ip[e.ip]
            b[0] += e.events
            b[1] += e.failures
            b[2] = e
        for ip, (ev, fail, e) in sorted(by_ip.items()):
            lines.append(
                f"MATCH (s:Session {{id: {q(s.session_id)}}}) "
                f"MERGE (p:IP {{addr: {q(ip)}}}) SET p.asn = {e.asn}, p.country = {q(e.country)}, p.city = {q(e.city)} "
                f"MERGE (s)-[f:FROM]->(p) SET f.events = {ev}, f.failures = {fail};")
    return "\n".join(lines) + "\n"
