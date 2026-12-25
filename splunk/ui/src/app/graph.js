// Identity -> session -> network / application graph for the network view, built on
// the page from the last detection run (each session carries its top edges).
// Adapted from fortiprint's host -> session -> peer graph.
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import noverlap from "graphology-layout-noverlap";

const sessionKey = (sid) => `s:${sid}`;
const idKey = (e) => `i:${e}`;
const ipKey = (ip) => `n:${ip}`;
const appKey = (a) => `a:${a}`;
export const sessionLabel = (sid) => sid.slice(sid.lastIndexOf("@") + 1);

export const NO_FILTER = { type: "any", kinds: [], minRisk: 0, signal: "", text: "", failedOnly: false, from: null, to: null,
  showIps: true, showApps: true, minShared: 1 };

/** true when f narrows nothing */
export const filterIsEmpty = (f) => !f || Object.entries(NO_FILTER).every(([k, v]) => JSON.stringify(f[k] ?? v) === JSON.stringify(v));

/**
 * The sessions the graph's filters keep. f: {type: any|anomalous|normal|OUTLIER|CLUSTER, kinds: identity
 * kinds (empty = all), minRisk, signal (a signal kind), text (part of an IP, app, resource, location,
 * network "AS…", identity or session id), failedOnly (a failed sign-in), from / to (session start, epoch s)}
 */
export function filterSessions(results, f = NO_FILTER) {
  const text = (f.text || "").trim().toLowerCase();
  const kinds = new Set(f.kinds || []);
  return results.filter((r) => {
    if (f.type === "anomalous" && !r.types.length) return false;
    if (f.type === "normal" && r.types.length) return false;
    if ((f.type === "OUTLIER" || f.type === "CLUSTER") && !r.types.includes(f.type)) return false;
    if (kinds.size && !kinds.has(r.kind)) return false;
    if (f.minRisk && (r.risk ?? r.analysis?.risk_score ?? 0) < f.minRisk) return false;
    if (f.signal && !(r.signal_kinds || (r.signals || []).map((x) => x.kind)).includes(f.signal)) return false;
    if (f.failedOnly && !(r.edges || []).some((e) => e.failed > 0)) return false;
    if (f.from != null && r.start < f.from) return false;
    if (f.to != null && r.start > f.to) return false;
    if (text) {
      const hay = [r.entity, r.display, r.session_id, ...(r.edges || []).flatMap((e) => [e.ip, e.app, e.resource, e.location, e.client, e.asn ? `as${e.asn}` : ""])];
      if (!hay.some((x) => x && String(x).toLowerCase().includes(text))) return false;
    }
    return true;
  });
}

/**
 * run: {results: [{session_id, entity, display, nn_score, types, cluster, signal_kinds, edges}]}
 * opts: {scope: "anomalies"|"all"|"entity", entity, maxSessions}
 */
export function buildGraph(run, { scope = "anomalies", entity = null, maxSessions = 3000, includeSimilarity = true, filter = null } = {}) {
  const f = { ...NO_FILTER, ...(filter || {}) };
  let picked = run.results;
  if (scope === "anomalies") {
    const ids = new Set(run.results.filter((r) => r.types.length).map((r) => r.entity));
    picked = run.results.filter((r) => ids.has(r.entity)); // anomalous identities with their normal sessions for contrast
  } else if (scope === "entity" && entity) {
    picked = run.results.filter((r) => r.entity === entity);
  }
  const inScope = picked.length;
  picked = filterSessions(picked, f);
  const matched = picked.length;
  const dropped = Math.max(0, picked.length - maxSessions);
  if (dropped) picked = [...picked].sort((a, b) => (b.types.length - a.types.length) || (a.nn_score - b.nn_score)).slice(0, maxSessions);
  const nodes = new Map(), edges = [];
  const addNode = (key, attrs) => { if (!nodes.has(key)) nodes.set(key, { key, ...attrs }); return nodes.get(key); };
  for (const r of picked) {
    const h = addNode(idKey(r.entity), { kind: "identity", label: r.display || r.entity, entity: r.entity, identityKind: r.kind, sessions: 0, anomalous: false });
    h.sessions++;
    if (r.types.length) h.anomalous = true;
    const signIns = (r.edges || []).reduce((s, e) => s + (e.sign_ins || 0), 0);
    addNode(sessionKey(r.session_id), {
      kind: "session", label: sessionLabel(r.session_id), session_id: r.session_id, entity: r.entity, display: r.display,
      nn_score: r.nn_score, types: r.types, cluster: r.cluster?.id || r.cluster || null, signals: r.signal_kinds, signIns,
    });
    edges.push({ source: idKey(r.entity), target: sessionKey(r.session_id), kind: "owns", weight: 1 });
    const perIp = new Map(), perApp = new Map();
    for (const e of r.edges || []) {
      const add = (m, k, extra) => {
        let p = m.get(k);
        if (!p) { p = { signIns: 0, failed: 0, succeeded: 0, via: new Set(), ...extra }; m.set(k, p); }
        p.signIns += e.sign_ins || 0; p.failed += e.failed || 0; p.succeeded += e.succeeded || 0;
        return p;
      };
      if (e.ip && f.showIps) add(perIp, e.ip, { asn: e.asn, location: e.location }).via.add(e.app || e.resource || "");
      const app = e.app || e.resource;
      if (app && f.showApps) add(perApp, app, {}).via.add(e.resource || "");
    }
    for (const [ip, p] of perIp) {
      const n = addNode(ipKey(ip), { kind: "ip", label: ip, ip, asn: p.asn, location: p.location, fanIn: 0, identities: new Set() });
      n.fanIn++; n.identities.add(r.entity);
      edges.push({ source: sessionKey(r.session_id), target: ipKey(ip), kind: "flow", signIns: p.signIns, failed: p.failed, succeeded: p.succeeded,
                   via: [...p.via].filter(Boolean).slice(0, 8), weight: Math.log10(10 + p.signIns) });
    }
    for (const [app, p] of perApp) {
      const n = addNode(appKey(app), { kind: "app", label: app, app, fanIn: 0, identities: new Set() });
      n.fanIn++; n.identities.add(r.entity);
      edges.push({ source: sessionKey(r.session_id), target: appKey(app), kind: "flow", signIns: p.signIns, failed: p.failed, succeeded: p.succeeded,
                   via: [...p.via].filter(Boolean).slice(0, 8), weight: Math.log10(10 + p.signIns) });
    }
  }
  if (includeSimilarity) {
    // cluster members are linked to each other so a campaign across identities is visible
    const byCluster = new Map();
    for (const r of picked) {
      const c = r.cluster?.id || (typeof r.cluster === "string" ? r.cluster : null);
      if (c) { if (!byCluster.has(c)) byCluster.set(c, []); byCluster.get(c).push(r.session_id); }
    }
    for (const [cid, sids] of byCluster) {
      for (let i = 0; i < sids.length; i++) for (let j = i + 1; j < sids.length; j++) {
        edges.push({ source: sessionKey(sids[i]), target: sessionKey(sids[j]), kind: "similar", cluster: cid, weight: 2 });
      }
    }
  }
  let out = [...nodes.values()].map((n) => (n.identities ? { ...n, identities: n.identities.size } : n));
  let kept = edges;
  if (f.minShared > 1) {
    // only the IPs and apps several identities share: common infrastructure, or a campaign's
    const gone = new Set(out.filter((n) => (n.kind === "ip" || n.kind === "app") && n.identities < f.minShared).map((n) => n.key));
    out = out.filter((n) => !gone.has(n.key));
    kept = edges.filter((e) => !gone.has(e.target));
  }
  return { nodes: out, edges: kept, dropped, sessions: picked.length, matched, inScope };
}

const COL = { identity: 0, session: 1, ip: 2, app: 3 };

/** Deterministic layout: identities | sessions | IPs | applications in columns. */
export function columnsLayout(data) {
  const cols = { identity: [], session: [], ip: [], app: [] };
  for (const n of data.nodes) cols[n.kind].push(n);
  cols.identity.sort((a, b) => (a.label < b.label ? -1 : 1));
  const rank = new Map(cols.identity.map((h, i) => [h.entity, i]));
  cols.session.sort((a, b) => rank.get(a.entity) - rank.get(b.entity) || (a.label < b.label ? -1 : 1));
  const sessRank = new Map(cols.session.map((s, i) => [`s:${s.session_id}`, i]));
  const peerRank = new Map();
  for (const e of data.edges) if (e.kind === "flow") {
    const r = sessRank.get(e.source);
    if (!peerRank.has(e.target) || r < peerRank.get(e.target)) peerRank.set(e.target, r);
  }
  for (const k of ["ip", "app"]) cols[k].sort((a, b) => (peerRank.get(a.key) ?? 0) - (peerRank.get(b.key) ?? 0) || (a.label < b.label ? -1 : 1));
  const pos = {};
  const H = Math.max(...Object.values(cols).map((c) => c.length), 1);
  for (const [k, ci] of Object.entries(COL)) {
    const arr = cols[k];
    arr.forEach((n, i) => { pos[n.key] = [ci * H * 0.5, -((i + 0.5) * H) / arr.length]; });
  }
  return pos;
}

/** ForceAtlas2 + noverlap layout. */
export function forceLayout(data, { iterations = 300, onProgress } = {}) {
  const g = new Graph({ type: "undirected", multi: true });
  let i = 0;
  for (const n of data.nodes) {
    const a = (2 * Math.PI * i++) / Math.max(1, data.nodes.length);
    const r = 10 + Math.min(2, COL[n.kind]) * 20;
    g.addNode(n.key, { x: r * Math.cos(a), y: r * Math.sin(a), size: n.kind === "identity" ? 6 : n.kind === "session" ? 4 : 2 });
  }
  for (const e of data.edges) if (g.hasNode(e.source) && g.hasNode(e.target)) g.addEdge(e.source, e.target, { weight: e.weight || 1 });
  const settings = { ...forceAtlas2.inferSettings(g), barnesHutOptimize: g.order > 1500, gravity: 1.5, scalingRatio: 6 };
  for (let it = 0; it < iterations; it += 50) {
    forceAtlas2.assign(g, { iterations: Math.min(50, iterations - it), settings, getEdgeWeight: "weight" });
    onProgress?.(it + 50, iterations, "ForceAtlas2");
  }
  if (g.order <= 5000) noverlap.assign(g, { maxIterations: 60, settings: { margin: 1, ratio: 1.2 } });
  const pos = {};
  g.forEachNode((k, a) => { pos[k] = [a.x, a.y]; });
  return pos;
}
